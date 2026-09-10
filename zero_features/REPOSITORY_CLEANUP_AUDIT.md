# Repository Cleanup Audit

**Date:** 2026-09-06
**Scope:** Full repository hygiene/cleanup inventory, read-only. No files were deleted, moved, or edited to produce this report except this report itself.
**Method:** Direct inspection (git history, `git ls-files`, `diff`, `grep`, `cargo check`) plus four parallel read-only research passes covering (1) the `docs/` vs `document/` documentation split, (2) root-level and miscellaneous tracked files, (3) `src/` retired-code and CI dead-reference sweep, (4) `version2/`, `spec/`, `.gitignore` hygiene, and cross-doc duplication against `zero_features/`. Every classification below is backed by a concrete piece of evidence (a commit, a grep result, a reproduced build/test failure, or a direct quote) — nothing is classified from filename alone.

---

## 1. Sync status

Local `main` was 8 commits behind `origin/main` at the start of this audit (the user had made direct GitHub-web-UI edits: uploading/deduplicating `PHASE_5`–`PHASE_9_MIGRATION_AND_DEAD_CODE.md` and `zero-payment-v4-research.md` into `document/migration/`, and deleting the root-level and duplicate-named copies). **No divergence existed** — local `main`'s tip was a strict ancestor of `origin/main`, so a `git merge --ff-only origin/main` was safe and lossless. Confirmed after sync:

```
HEAD:        2bc7f8f4c2b9b216a14d1223c20de96434f4764b
origin/main: 2bc7f8f4c2b9b216a14d1223c20de96434f4764b
```

Local `main` exactly matches `origin/main`. Zero work lost, zero conflicts, zero force operations used.

---

## 2. Priority cleanup lists

### SAFE TO DELETE

Confidently unnecessary, with strong or repeated evidence — but still not deleted; awaiting your approval.

| Path | Why |
|---|---|
| `ZeroProtocol_Investor_Deck_2026.pptx` | Business/investor material, zero engineering references. **The repository's own prior audits already recommend removing it**: `ENGINEERING_LOG.md` lists it under "in-tree scratchpads... remove," and `version2/phase-09-v2-transition/REPOSITORY_REORGANIZATION_PLAN.md` finding M-07 explicitly states "Out of the source repository — binary business artefacts in a protocol source tree. Not reviewable, not versioned meaningfully." Not a new finding — this session just re-confirmed it. |
| `ZeroProtocol_InvestorPitch.pptx` | Same as above — named explicitly in the same two prior internal findings. |
| `metadata.json` | An orphaned Google AI-Studio/app-hosting platform manifest (`majorCapabilities: ["MAJOR_CAPABILITY_SERVER_SIDE_GEMINI_API"]`) unrelated to this project's toolchain. Whole-repo grep for `"metadata.json"` returns zero hits anywhere — no doc, script, or CI references it. |
| `docs/migration/SRC_DEAD_CODE_AND_REMOVAL_CATALOG.md` | Byte-for-byte identical to `document/migration/SRC_DEAD_CODE_AND_REMOVAL_CATALOG.md`. `document/` is the actively-maintained tree (see §6); this is a stale, redundant copy. |
| `docs/migration/V2_V3_CLAIM_BY_CLAIM_AUDIT.md` | Byte-for-byte identical to `document/migration/V2_V3_CLAIM_BY_CLAIM_AUDIT.md`. Same reasoning. |
| `docs/migration/ZDIL_PHASE1_IMPLEMENTATION_PLAN.md` | Byte-for-byte identical to `document/migration/ZDIL_PHASE1_IMPLEMENTATION_PLAN.md`. Same reasoning. |

### LIKELY SAFE TO DELETE — HUMAN REVIEW

Appear obsolete but deserve your confirmation before anything happens.

| Path | Why review is needed |
|---|---|
| `docs/migration/V3_COMPLETE_MIGRATION_AUDIT.md` vs `document/migration/V3_COMPLETE_MIGRATION_AUDIT.md` | 99% identical (201 lines each) but differ by one line of wording about ADR-0014's scope (one says "Traffic Shaping, Rate Ladders, Poisson Cover, Mix Delays," the other adds "Privacy Profiles" to the front). Pick which wording is correct, then delete the other copy. |
| `server.js`, `package.json`, `.env.example` | A small, self-contained Express dev-server that serves `visualization/index.html` locally and returns two mock JSON endpoints with hardcoded fake data. Not referenced by any CI workflow, README, or `zero_features/` doc. `visualization/index.html` itself is a documented, intentional static marketing page (see KEEP below) that doesn't need a server to be viewed — it's plain HTML/CDN JS. This trio looks like disconnected local-dev convenience tooling for something that doesn't need a server. Not proven dead (still functional), so flagged for your call rather than "safe to delete." |
| `tools/gen-codec-vectors.py`, `tools/gen-cookie-vectors.py`, `tools/gen-handshake-vectors.py`, `tools/gen-kdf-vectors.py`, `tools/gen-session-key-vectors.py`, `tools/gen_sr_vectors.py`, `tools/gen-transcript-vectors.py` | Zero references found anywhere in the tracked repository (no CI, no doc, no code comment). Likely one-time vector-generation provenance for files under `spec/vectors/`. Recommend confirming no future vector-regeneration need exists before removing — these are the only tool that could regenerate their corresponding `spec/vectors/*.json` if a primitive's implementation ever changes. |
| `tools/gen-adiantum-vectors.py` **or** `examples/gen_adiantum_vectors.rs` (pick one) | Two parallel implementations of the same Adiantum test-vector generator (one Python, one Rust) — neither is invoked by any CI job. `examples/gen_adiantum_vectors.rs`'s own doc-comment says it's meant to be invoked via `cargo run --example gen_adiantum_vectors`, and `tools/gen-adiantum-vectors.py`'s docstring cross-references it as the source for `spec/vectors/adiantum_onion_fwd.json` — they may already be duplicates of each other's output. Worth a diff of their generated output before picking which to keep. |

### KEEP

Active, load-bearing files confirmed in use.

| Category | Examples |
|---|---|
| Core source | All of `src/*.rs` — every file is `mod`-declared somewhere (main.rs, lib.rs, or a nested `mod.rs`), and no orphaned/undeclared `.rs` file was found anywhere under `src/`. |
| `src/sphinx.rs` specifically | **Confirmed load-bearing, not legacy** — called directly from `node_loop.rs` (the live relay receive loop), `daemon.rs` (client circuit construction/reply-MAC), `client.rs`, `hs_relay.rs`, `forwarder.rs`. See §7 for the documentation-accuracy problem this creates. |
| CI-invoked scripts | `scripts/check_privacy_log_fields.sh`, `scripts/update_claude_md.sh` — both directly invoked by `.github/workflows/ci.yml`/`project-tracker.yml`. |
| Cargo-registered tool binaries | `tools/sign_descriptor_vector.rs`, `tools/gen_consensus_verify_vectors.rs` — both real `[[bin]]` targets in `Cargo.toml`, both use real `zero_protocol::` APIs. |
| `wintun.dll` | Loaded by `src/tun_windows.rs`, bundled by `.github/workflows/release.yml`, copied by `install.ps1` — the only tracked binary blob in the repo, and genuinely needed. |
| `deny.toml` | Consumed by `ci.yml`'s `cargo-deny` job (`EmbarkStudios/cargo-deny-action@v2`). |
| `examples/gen_adiantum_vectors.rs` | See LIKELY SAFE TO DELETE above re: its duplicate — but the file itself is a real, working generator, not junk. |
| `testnet/`, `deploy/` | Self-documented dev/test and operator tooling, each script traceable to a specific named work item in `ENGINEERING_LOG.md`. |
| `paper/`, `visualization/index.html` | Both explicitly documented in `ZERO_PROTOCOL_KNOWLEDGE.md` as intentional artifacts (an academic paper draft; a standalone static marketing/3D-visualization page, explicitly noted as disconnected from the real `:9090`/`:9091` metrics endpoints by design). |
| `ENGINEERING_LOG.md`, `CHANGELOG.md`, `SECURITY.md`, `SECURITY_AUDIT_LOG.md`, `ZERO_PROTOCOL_KNOWLEDGE.md`, `CONTRIBUTING.md` | All actively maintained and describe the current V3 codebase (some have broken *internal* cross-references — see §9 — but the files themselves are current and real). |
| `document/AGENT_CHANNEL.md`, `document/V3_MASTER.md`, `document/zero-payment-v4-research.md` | Confirmed active: `V3_MASTER.md` is a live, dated, append-only findings tracker (open items as recent as this development cycle); `AGENT_CHANNEL.md` is current meta-instructions for AI agents working in this repo; `zero-payment-v4-research.md` is an active forward-looking research document. |

### HISTORICAL — KEEP

Not currently wired into anything live, but legitimate design/decision/audit history that should not be deleted.

| Path | Why it's history, not junk |
|---|---|
| `version2/` (139 files) | A documentation-only "V2 redesign" effort, abandoned when V3 development began. Arrived in the same single bulk commit (`5c5ee6e`, 2026-08-16) as the initial `src/` tree and every other document, and was **never touched again in the 89 commits since** — no code, script, or CI ever reads from it, and CLAUDE.md/README.md/`zero_features/` never mention it. Its own `VERIFIED_FINDINGS_REGISTER.md` (86 findings against pre-V3 branch `windows-native`) never reconciles against V3 at all. This is a frozen planning artifact from an abandoned redesign track — a real design-decision record, not something to delete, but you should know it does not describe the current codebase. |
| `document/migration/phase-0-node-decomposition.md` | Explicitly self-marked "Status: AWAITING APPROVAL — do not begin implementation until this document is signed off," "Branch: v2" — an unactioned V2-track work order, same abandoned status as `version2/` itself. |
| `Zero_Protocol_Adversarial_Audit.md` | Confirmed to be the exact audit `version2/README.md` refers to ("an independent adversarial audit... conducted without repository access"). Historical input to the (also historical) `version2/` effort. |
| `ZERO_PROTOCOL_PROTOCOL_AUDIT_V2_20260727.md` | A later, repo-grounded audit that explicitly states it supersedes both `Zero_Protocol_Adversarial_Audit.md` and the 2026-07-15 snapshot of `SECURITY_AUDIT_LOG.md`; became the V2 design baseline. |
| `document/decisions/0001`–`0028` (28 ADRs) | The real, current, complete ADR sequence for V3 — append-only per CLAUDE.md's own rule, never delete. |
| `version2/adr/` (26 files, `ADR-XXX-name.md` scheme) | A separate, non-overlapping ADR numbering scheme from the abandoned V2 track — historical, self-contained, not to be confused with `document/decisions/`. |
| The ~80 files unique to `docs/migration/` (not duplicated in `document/migration/`) | Point-in-time audit/completion reports from earlier development phases. `docs/` (outside `docs/migration/`, which is its only subdirectory) has received no commits since 2026-08-28, but these files record real historical audit work and contain content not preserved anywhere else — see §6 for the full duplication map. |
| `fuzz/` | A real `cargo-fuzz` setup (5 targets, own `Cargo.toml`) that is committed **scaffolding for planned future work, not yet functional** — every target calls a `*_fuzz_entry` shim function that does not exist anywhere in `src/` today (confirmed via grep), and no CI job runs it despite the README claiming one is "in place." Not dead code to remove; it's an unfinished, honestly-labeled TODO. |
| `tools/adiantum-verify/` | A standalone Cargo sub-crate (deliberately excluded from the root workspace, like `fuzz/`) that verifies the Adiantum implementation against Google's reference vectors — a legitimate, self-documented, manually-run verification tool. |

### DO NOT TOUCH

Security-sensitive, operational, or genuinely uncertain — do not act on these without explicit direction.

| Path | Reason |
|---|---|
| `deploy_nodes.sh` | Contains **real production/test infrastructure IP addresses** (`204.168.195.49`, `204.168.174.147`, `204.168.177.167`, `89.167.84.13`), cross-confirmed as real, TCP-probed VPS hosts by `ENGINEERING_LOG.md`'s own R20-1 entry, and the same IPs are duplicated in `server.js`'s mock data and `src/config.rs`'s fallback seed constants. Not obsolete — it's actively documented, real operational tooling — but flagged here because real infrastructure addresses are committed to source control in three separate places. This is a sensitive-data hygiene question for you to decide on (rotate/redact/accept), not a cleanup-deletion question. |
| `release.json`, `release.sig` (repo root) | Real output format of `zero release sign` (per `src/release_signing.rs`), but the checked-in copy has an **empty file map** (`"files": {}`) and a mid-2026 timestamp — looks like incidental leftover output from an early test run rather than a deliberately-curated example. No `.gitignore` rule exists for this pattern anywhere in the repo. Not touched pending your decision on whether these should be gitignored/regenerated or kept as a worked example. |
| `.gitignore` (encoding defect, not the whole file) | The file's last two lines are genuinely corrupted — encoded in UTF-16LE with embedded NUL bytes, meant to read `.ua/` and `timing_only.txt` but non-functional as ignore patterns today (confirmed via `git check-ignore -v`, both return "not ignored"). See §8 for full detail. This needs a content fix, not a deletion — flagged here so it isn't accidentally deleted outright instead of repaired. |

---

## 3. Full classification table

Recommendations: `KEEP` · `KEEP AS HISTORY` · `ARCHIVE` · `REVIEW` · `SAFE TO DELETE` · `SAFE TO GITIGNORE` · `DO NOT TOUCH`

| Path | Category | Evidence | Referenced By | Recommendation | Risk |
|---|---|---|---|---|---|
| `ZeroProtocol_Investor_Deck_2026.pptx` | H (definitely obsolete) | Named explicitly in `ENGINEERING_LOG.md` and `version2/phase-09-v2-transition/REPOSITORY_REORGANIZATION_PLAN.md` (finding M-07) as a removal candidate | Nothing engineering-related | SAFE TO DELETE | Low |
| `ZeroProtocol_InvestorPitch.pptx` | H | Same as above | Nothing | SAFE TO DELETE | Low |
| `metadata.json` | H | Zero references repo-wide; AI-Studio platform manifest, wrong project entirely | Nothing | SAFE TO DELETE | Low |
| `docs/migration/SRC_DEAD_CODE_AND_REMOVAL_CATALOG.md` | K (duplicate) | Byte-identical to `document/migration/` twin | N/A (superseded copy) | SAFE TO DELETE | Low |
| `docs/migration/V2_V3_CLAIM_BY_CLAIM_AUDIT.md` | K | Byte-identical to `document/migration/` twin | N/A | SAFE TO DELETE | Low |
| `docs/migration/ZDIL_PHASE1_IMPLEMENTATION_PLAN.md` | K | Byte-identical to `document/migration/` twin | N/A | SAFE TO DELETE | Low |
| `docs/migration/V3_COMPLETE_MIGRATION_AUDIT.md` | K | 1-line diff from `document/migration/` twin | N/A | REVIEW | Low |
| `docs/` (remaining ~80 files under `migration/`) | F (historical) | No commits since 2026-08-28; unique content, not duplicated | Cited by nothing live | KEEP AS HISTORY | None |
| `document/decisions/0001`–`0028` | B (required documentation) | Complete, current, append-only ADR sequence | CLAUDE.md's own rules; cited throughout `zero_features/` | KEEP | None |
| `document/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md` | B | Current normative rationale doc | CLAUDE.md (with a wrong path, see §5) | KEEP | None |
| `document/migration/INVENTORY.md` | I (generated) | "Generated; do not hand-edit" per its own header and CLAUDE.md | `scripts/v3_inventory.py` regenerates it | KEEP | None (do not hand-edit) |
| `document/migration/PROPOSED-DISPOSITIONS.md` | G (needs decision) | Self-marked "PROPOSED — awaiting review" | N/A | REVIEW | Low |
| `document/migration/phase-0-node-decomposition.md` | F | Self-marked "AWAITING APPROVAL," never actioned, "Branch: v2" | N/A | KEEP AS HISTORY | None |
| `document/AGENT_CHANNEL.md` | A (required, active) | Current meta-instructions for AI agent sessions | N/A (self-contained) | KEEP | None |
| `document/V3_MASTER.md` | A | Live, dated, append-only findings tracker with open items | Referenced by `AUTHORITATIVE_NODE_INSTALLATION_AND_OPERATIONS.md` | KEEP | None |
| `document/zero-payment-v4-research.md` | A | Active forward-looking payments research doc | N/A | KEEP | None |
| `version2/` (139 files) | F | Abandoned V2 redesign track; arrived+froze in one bulk commit, never touched again; zero live references | None (orphaned by design) | KEEP AS HISTORY | None |
| `src/sphinx.rs` | A (required) | Called from `node_loop.rs`, `daemon.rs`, `client.rs`, `hs_relay.rs`, `forwarder.rs` — live relay/client path | `mod sphinx;` in main.rs + lib.rs | KEEP | High if touched — see §7, this is load-bearing crypto code the docs incorrectly call retired |
| `src/economics.rs`, `src/proof_of_relay.rs` | Already deleted (commit `e3cc483`) | Confirmed absent; `zero_features/DOCUMENTATION_AUDIT.md` line 70 incorrectly still describes them as present | N/A | N/A — files don't exist; fix the doc, not the (nonexistent) files | N/A |
| `src/credentials.rs` (ADR 0015 scheme) | Already deleted (commit `e3cc483`) | Confirmed absent, docs accurate | N/A | N/A | N/A |
| `src/zdil/*.rs` (9 files) | C (active test/fixture) | Declared + tested by 9 dedicated test files; zero production call sites beyond type signatures, by documented design | 9 `tests/phase1[a-i]_zdil_*` files | KEEP | None — matches existing docs exactly |
| `src/bridge.rs`, `src/quic_transport.rs`, `src/transport_selector.rs` | C | Declared in `lib.rs` only, absent from `main.rs` — not compiled into the `zero` binary at all | `tests/phase4_transport_bridge_tests.rs`, `tests/phase1g_zdil_params_tests.rs` | KEEP | None |
| `tests/c3_1_l4_retirement_tests.rs` | C | Tests L4 privacy-profile retirement/absence against real library code | Real `cargo test` target | KEEP | None |
| `tests/phase1[a-i]_zdil_*_tests.rs` (9 files) | C | Every subject module they test still exists in `src/zdil/` | Real `cargo test` targets | KEEP | None |
| `.github/workflows/release.yml` | D (active CI/CD) | Fixed this session (was packaging a nonexistent `zero-node` binary); now internally consistent | Fires on `v*` tags | KEEP | None |
| `.github/workflows/ci.yml` | D | No dead references found; deliberately scoped to `--lib`/`--bin zero` (documented reason: `--all-targets` fails without `dev-fixtures`) | Fires on every push | KEEP | None |
| `.github/workflows/project-tracker.yml` | D, with defects | (1) triggers on nonexistent branch `windows-native`; (2) auto-generated PR body cites nonexistent `SECURITY_AUDIT.md`/`ARCHITECTURE_REVIEW.md`; (3) its `ci-gate` job runs `cargo test --all`/`--all-targets` **without** `--features dev-fixtures`, which was reproduced this session as a real compile failure (`E0432` unresolved imports in `tests/pg5_v3_*` files) | Fires on push to `main` | REVIEW | Medium — this job is currently broken and would fail on every push if it isn't already known/ignored |
| `scripts/v3_inventory.py` | D | Real generator for `document/migration/INVENTORY.md`, but its own usage docstring shows the wrong output path (`docs/migration/INVENTORY.md`) | Manual, documented | KEEP (fix the docstring path) | Low |
| `fuzz/` | J-adjacent (incomplete WIP, not junk) | 5 real fuzz targets, but all call a `*_fuzz_entry` shim function that doesn't exist in `src/` yet; not referenced by any CI job despite its README claiming one exists | None currently | REVIEW | None (doesn't compile as-is; either finish the shims or update the README) |
| `server.js`, `package.json`, `.env.example` | G (possibly obsolete) | Small Express dev-server + env template for `visualization/index.html`; unreferenced by CI/docs; `.env.example`'s only two fields (`PORT`, `NODE_ENV`) are non-secret placeholders | None found | REVIEW | Low |
| `visualization/index.html` | B | Explicitly documented in `ZERO_PROTOCOL_KNOWLEDGE.md` as an intentional static marketing/visualization page | `ZERO_PROTOCOL_KNOWLEDGE.md` | KEEP | None |
| `paper/` | B | Explicitly documented academic paper draft | `ZERO_PROTOCOL_KNOWLEDGE.md` | KEEP | None |
| `release.json`, `release.sig` (root) | I (generated, likely stray) | Empty file map, mid-2026 timestamp, no gitignore rule anywhere for this pattern | N/A | DO NOT TOUCH pending your call | Low |
| `wintun.dll` | A | Load-bearing (see KEEP table) | `src/tun_windows.rs`, `release.yml`, `install.ps1` | KEEP | High if removed — breaks Windows builds |
| `deploy_nodes.sh` | E (active install/ops), also sensitive | Real infrastructure IPs, documented in `document/NODE_INSTALLATION_AND_MIX_CONFIGURATION.md` §9 | Operator manual command | DO NOT TOUCH pending your call on the IPs | Medium (sensitive data, not obsolescence) |
| `.gitignore` (last 2 lines only) | L (machine/encoding defect) | UTF-16LE-encoded, non-functional ignore patterns (`.ua/`, `timing_only.txt`) confirmed via `git check-ignore` | N/A | REVIEW (repair encoding) | None — currently inert, not actively harmful |
| Secrets sweep (whole repo) | — | No private keys, credential files, `.env` (only `.env.example`), or high-entropy key material found anywhere | N/A | N/A | None found |
| Build/machine artifacts (whole repo) | — | No `target/`, `*.log`, `*.bak`, `.DS_Store`, `.vscode/`, `.idea/`, or similar tracked anywhere | N/A | N/A | None found |

---

## 4. Duplicate / stale document list

### `docs/` vs `document/` — the central structural finding

Two parallel top-level documentation trees exist. **`document/` is the actively-maintained, current tree** (commits through today, 2026-09-06); **`docs/`'s only subdirectory, `docs/migration/`, has received no commits since 2026-08-28** — 9 days before this audit, and every commit since then that touched documentation went to `document/` instead (28 ADRs, the authoritative-node guide, the binary-distribution guide, this week's install-script fixes, etc.).

- **CLAUDE.md's own "Source of truth" table cites three paths that do not exist**: `docs/decisions/`, `docs/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md`, `docs/migration/INVENTORY.md`. The real files live at `document/decisions/`, `document/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md`, `document/migration/INVENTORY.md` respectively.
- This exact discrepancy has **already been flagged three separate times** by prior audit reports sitting inside `docs/migration/` itself (`RUNTIME-6_HIDDEN_SERVICE_V3_ARCHITECTURE_AUDIT.md`, `V3_COMPLETE_INDEPENDENT_VALIDATION_AUDIT.md`, `DHT_V3_CONSENSUS_SOURCE_ARCHITECTURE_DECISION.md`) — and never corrected in CLAUDE.md itself.
- `scripts/v3_inventory.py`'s own usage docstring repeats the wrong path (`--out docs/migration/INVENTORY.md`) — a real script, not just prose, pointing at the wrong location.
- Four filenames exist in both trees: three are byte-identical duplicates (listed in §2/§3); one (`V3_COMPLETE_MIGRATION_AUDIT.md`) differs by a single line of wording.
- **Current authoritative source, going forward: `document/`.** `docs/migration/`'s remaining ~80 unique files are legitimate historical audit records, not junk, but should not be treated as a live documentation tree.

### Other duplication found

| Current authoritative source | Old/duplicate source | What differs | Recommendation |
|---|---|---|---|
| `tools/gen-adiantum-vectors.py` | `examples/gen_adiantum_vectors.rs` | Two language implementations of the same vector generator | REVIEW — diff their output, keep one |
| `zero_features/13-authoritative-nodes-and-pg5.md` + `zero_features/AUTHORITY_AND_CONSENSUS.md` (deliberately paired, cross-linked) | `document/AUTHORITATIVE_NODE_INSTALLATION_AND_OPERATIONS.md` | Different altitude (mechanics+governance split vs. a single long operator runbook), not true duplicates | KEEP all three, no action |
| `document/BINARY_DISTRIBUTION_AND_INSTALLER_GUIDE.md` | `zero_features/28-release-signing-and-upgrades.md` | Different subsystems (installer packaging design vs. signed-update mechanism) | KEEP both, no action |

### A self-inconsistency this session introduced (found by this audit, not fixed by it)

**`zero_features/NODE_INSTALLATION_OPERATIONS_GUIDE.md`** (written earlier in this session) still contains the warning *"these two scripts [`install.sh`/`install.ps1`] describe a different, non-matching binary... Do not follow their syntax."* That warning was accurate when written, but **`install.sh`/`install.ps1` were subsequently fixed later in this same session** to be real, correct, working installers (and `document/NODE_INSTALLATION_AND_MIX_CONFIGURATION.md` §0 was updated to match). `zero_features/NODE_INSTALLATION_OPERATIONS_GUIDE.md`'s warning was never revisited and is now itself the stale one. Flagging this explicitly since it's a genuine, current inaccuracy, not merely a candidate for archival.

### Documentation-vs-reality errors found (not duplication, but accuracy bugs worth listing here)

| File | Claim | Reality | Evidence |
|---|---|---|---|
| `README.md` (lines 7-8, 223) | "`sphinx.rs`/`pq_sphinx.rs`... those files no longer exist in this repository" | `src/sphinx.rs` (909 lines) exists and is actively called from the live relay/client path (`node_loop.rs`, `daemon.rs`, `client.rs`, `hs_relay.rs`, `forwarder.rs`) | `mod sphinx;` in main.rs:75 and lib.rs:61; multiple real call sites |
| `zero_features/DOCUMENTATION_AUDIT.md` (line 70) | "`economics.rs`/`proof_of_relay.rs`... files still physically present" | Both were deleted six days before this doc's last edit, in commit `e3cc483` | `git log`, `git ls-files` confirm absence |
| `CONTRIBUTING.md`, `SECURITY.md` | Reference `Security/NEXTPLAN.md`, `Security/SECURITY_AUDIT_LOG.md`, `Security/MERGE_READINESS_AUDIT.md` | No `Security/` directory (capitalized) exists anywhere in the tracked repo; the real file is `SECURITY_AUDIT_LOG.md` at repo root | `git ls-files` / `find` confirm absence |
| `CONTRIBUTING.md` | Clone URL uses `Zero_VPN` as the repo/directory name | Real repo is `Distributed-autonomous-network-intelligence` (already corrected in `document/NODE_INSTALLATION_AND_MIX_CONFIGURATION.md`'s clone instructions this session) | `git remote -v` |
| `.github/workflows/project-tracker.yml` | Auto-generated PR checklist cites `SECURITY_AUDIT.md`, `ARCHITECTURE_REVIEW.md` | Neither exists at those paths (real/differently-named equivalents exist elsewhere) | `find`/`git ls-files` confirm absence |

None of these were corrected as part of this audit — flagged for a future, separate documentation-fix pass.

---

## 5. Generated / temporary artifacts

**None found tracked in git.** Explicit sweep for `target/`, `*.log`, `*.tmp`, `*.bak`, `*.orig`, `*.rej`, `core.*`, `*.profraw`, `*.gcda`, `*.gcno`, `.DS_Store`, `Thumbs.db`, `*.swp`/`*.swo`, `*~`, `.idea/`, `.vscode/` returned zero matches across the entire tracked file list — confirmed independently by two separate passes.

`release.json`/`release.sig` at repo root are the one borderline case: real output format of a real command (`zero release sign`), but the checked-in copy looks like incidental leftover generated output (empty file map) rather than a deliberate example — see §3/DO NOT TOUCH.

---

## 6. Unused / possibly obsolete source files

**No unused or orphaned `.rs` file was found anywhere under `src/`.** Every file has at least one `mod` declaration reachable from `main.rs`, `lib.rs`, or a nested `mod.rs`, including feature-gated (`dev-fixtures`, `payments_bprime`) and OS-gated (`tun_windows.rs`, Windows-only) files. No source code is recommended for removal by this audit — per your instructions, this was a classification pass only, not a refactor.

Two files declared only in `lib.rs` (not `main.rs`) — `bridge.rs`, `quic_transport.rs`, `transport_selector.rs` — are not compiled into the `zero` binary at all, reachable only via the library crate's own test suite. Not orphaned; a deliberate library/binary split.

---

## 7. Gitignore issues

| Path | Why it should be ignored | Currently tracked? | Recommended remediation |
|---|---|---|---|
| N/A — `.gitignore` itself is the issue | The file's final two lines are corrupted: UTF-16LE-encoded with embedded NUL bytes, meant to read `.ua/` and `timing_only.txt` | N/A (the corruption is in `.gitignore`'s own content, not a tracked file it fails to cover) | Repair the encoding of those two lines (plain ASCII/UTF-8, no embedded NULs) so the intended ignore patterns actually take effect. Confirmed non-functional today via `git check-ignore -v .ua/test` and `git check-ignore -v timing_only.txt` — both report "not ignored." |
| N/A | No IDE-directory patterns (`.vscode/`, `.idea/`) or OS-artifact patterns (`.DS_Store`, `Thumbs.db`) exist in `.gitignore` at all | N/A — none currently tracked, so no active violation | Optional hardening: add these patterns preemptively. Not urgent since nothing is currently tracked that needs it. |
| `fuzz/target/` | `fuzz/` is its own separate Cargo workspace member (`[workspace] members = ["."]` in `fuzz/Cargo.toml`); the root `.gitignore`'s `/target` pattern is anchored to repo root only | Not currently tracked (checked) | Optional: add a nested `.gitignore` inside `fuzz/` if fuzzing is ever run locally from within that directory. |
| `testnet/` Docker build context | No `.dockerignore` exists anywhere in the repo, including alongside `testnet/Dockerfile` | N/A | Optional: add a `.dockerignore` if `testnet/`'s Docker build is ever run from the repo root as its context. |

`.gitattributes` was checked and found correct — it explicitly forces `*.ps1`/`*.bat`/`*.cmd` to CRLF and everything else to LF, which is the right policy and already correctly handles the Windows installer script.

---

## 8. CI/CD stale references

Two workflows (`ci.yml`, `release.yml`) are clean — no dead references, no leftover `zero-node` naming bugs (this session's earlier fix holds). One workflow has real, concrete defects:

**`.github/workflows/project-tracker.yml`:**
1. Triggers on `branches: [main, windows-native]` — `windows-native` does not exist as a branch in this repository (confirmed via `git branch -a` and `git ls-remote --heads origin`). Inert, not harmful, but stale.
2. Its auto-generated tracker-PR body asks reviewers to consult `SECURITY_AUDIT.md` and `ARCHITECTURE_REVIEW.md` — **neither file exists** at those paths anywhere in the tracked repository.
3. Its `ci-gate` job runs `cargo clippy --all-targets --no-deps -- -D warnings` and `cargo test --all` with no `--features dev-fixtures`. **This was reproduced directly during this audit**: `cargo check --all-targets` fails with `E0432 unresolved import` errors in `tests/pg5_v3_node_environment_test.rs` and `tests/pg5_v3_real_traffic_test.rs`, which import `dirauth::dev_admin_da`/`dev_pg5_process`/`dev_trust_anchor` — all `#[cfg(feature = "dev-fixtures")]`-gated. `ci.yml`'s own clippy job has a comment explicitly documenting this exact failure mode as the reason it deliberately avoids `--all-targets`; `project-tracker.yml`'s `ci-gate` job was apparently never updated to match and would fail today if it actually runs on a qualifying push.

This is a real, currently-broken piece of CI configuration — flagged for a fix decision, not touched by this audit.

---

## 9. Sensitive-file findings

**No secrets found.** Explicit sweep for private-key headers (`BEGIN ... PRIVATE KEY`, `BEGIN RSA`, `BEGIN OPENSSH`), AWS-style access-key patterns, and tracked `.pem`/`.p12`/`.pfx`/`.key` files, plus a check for any literal `.env` (only `.env.example` exists, which is fine), `credentials.json`, or `secrets.yaml`/`.toml` — all returned zero matches, confirmed by two independent passes.

**One real sensitive-data concern, not a credential leak but worth your attention**: `deploy_nodes.sh` (and, duplicated, `server.js`'s mock data and `src/config.rs`'s fallback constants) hardcode what are confirmed to be **real, TCP-probed production/test VPS IP addresses** (per `ENGINEERING_LOG.md`'s own R20-1 entry). Relay IP addresses are meant to be publicly discoverable in an onion-routing network's consensus by design, so this is not a credential/secret leak in the traditional sense — but committing the same four real addresses to source control in three separate files is worth a deliberate decision (accept, since they're meant to be public anyway; or rotate/redact if these are meant to stay private test infrastructure).

---

## 10. Final repository health check

```
git status
```
```
On branch main
Your branch is up to date with 'origin/main'.

nothing to commit, working tree clean
```

```
git diff --stat
```
_(empty — no tracked file differs from HEAD)_

```
git diff --check
```
_(empty — no output, no whitespace errors)_

The only change in the working tree versus `origin/main` is the new, untracked `zero_features/REPOSITORY_CLEANUP_AUDIT.md` file itself.

```
git rev-parse HEAD
2bc7f8f4c2b9b216a14d1223c20de96434f4764b

git rev-parse origin/main
2bc7f8f4c2b9b216a14d1223c20de96434f4764b
```

Both match.

---

## Summary

1. **Sync status**: Fast-forwarded cleanly, zero divergence, zero loss.
2. **Current main commit SHA**: `2bc7f8f4c2b9b216a14d1223c20de96434f4764b`
3. **Local main == origin/main**: Yes, exactly.
4. **Files audited**: All 673 tracked files, via full inventory plus four targeted deep-dive passes.
5. **Suspicious files found**: ~30 concrete findings across duplication, staleness, and hygiene categories (see tables above).
6. **Safe-to-delete candidates**: 6 (2 investor `.pptx` files, 1 orphaned `metadata.json`, 3 byte-identical `docs/migration/` duplicates).
7. **Review-required candidates**: ~12 (1 near-duplicate migration audit, the `server.js`/`package.json`/`.env.example` dev-tooling cluster, 8 unreferenced `tools/gen-*.py` vector generators, 1 duplicate vector-generator pair, `PROPOSED-DISPOSITIONS.md`, the `project-tracker.yml` CI defects, `fuzz/`'s incomplete shims).
8. **Historical files that should remain**: `version2/` (139 files), `docs/migration/`'s ~80 unique files, `document/migration/phase-0-node-decomposition.md`, both pre-V2 audit documents, `version2/adr/`, `tools/adiantum-verify/`.
9. **Generated/temp artifacts**: None tracked (confirmed by two independent sweeps). `release.json`/`release.sig` at root are a borderline, likely-stray generated pair flagged for your decision.
10. **Duplicate/stale documentation**: The `docs/` vs `document/` split (central finding — `document/` is authoritative, `docs/` outside `migration/` is frozen since 2026-08-28), 4 overlapping migration-audit filenames, and a self-inconsistency this session introduced in `zero_features/NODE_INSTALLATION_OPERATIONS_GUIDE.md`.
11. **Unused/possibly obsolete source files**: None found in `src/` — every file is declared and reachable (some feature/OS-gated, some lib-only, all intentional).
12. **Gitignore issues**: One real defect (corrupted UTF-16LE lines, two non-functional ignore patterns) plus optional hardening gaps (no IDE/OS-artifact patterns).
13. **CI/CD stale references**: `ci.yml`/`release.yml` clean; `project-tracker.yml` has a stale branch trigger, two broken doc-path references, and a `ci-gate` job confirmed to fail today without `--features dev-fixtures`.
14. **Sensitive-file findings**: No secrets/credentials found. Real infrastructure IP addresses are committed in three places (`deploy_nodes.sh`, `server.js`, `src/config.rs`) — not a credential leak, but flagged for your review.
15. **Exact file created for this audit**: `zero_features/REPOSITORY_CLEANUP_AUDIT.md` (this file).
16. **Final git status**: Clean; only this new, untracked report file exists beyond `origin/main`'s exact content.
17. **NO FILES DELETED.**

**READY FOR HUMAN CLEANUP APPROVAL.**
