# Pre-Commit Scope Audit

**Read-only audit. No code modified, nothing committed, nothing pushed while producing this
document.**

Baseline: `HEAD` = `e88ed21` ("docs: add independent V3 complete validation audit") — the
commit already on `origin/claude/zero-protocol-v3-audit-8kxac9` before any R0 or Critical 1
work began. All diffs below are `git diff HEAD` (working tree vs. this baseline).

---

## Changed files — full list with classification

| # | File | Status | Hunks | Classification |
|---|---|---|---|:---:|
| 1 | `Cargo.toml` | Modified | 1 | **(1) R0 mechanical build restoration** |
| 2 | `src/bridge.rs` | Modified | 1 | **(1) R0 mechanical build restoration** |
| 3 | `src/daemon.rs` | Modified | 3 | **(2) Critical 1 security remediation** |
| 4 | `src/dirauth/consensus.rs` | Modified | 1 | **(1) R0 mechanical build restoration** |
| 5 | `src/handshake_runtime.rs` | Modified | 1 | **(1) R0 mechanical build restoration** |
| 6 | `src/lib.rs` | Modified | 1 | **(1) R0 mechanical build restoration** |
| 7 | `src/main.rs` | Modified | 1 | **(1) R0 mechanical build restoration** |
| 8 | `src/node_loop.rs` | Modified | 3 | **Mixed — see per-hunk breakdown below** |
| 9 | `src/path_selection.rs` | Modified | 1 | **(1) R0 mechanical build restoration** |
| 10 | `src/proof_of_relay.rs` | Modified | 2 | **(1) R0 mechanical build restoration** |
| 11 | `src/quic_transport.rs` | Modified | 6 | **(1) R0 mechanical build restoration** |
| 12 | `src/replay.rs` | Modified | 1 | **(1) R0 mechanical build restoration** |
| 13 | `src/tls_transport.rs` | Modified | 4 | **(1) R0 mechanical build restoration** |
| 14 | `src/transport.rs` | Modified | 10 | **(1) R0 mechanical build restoration** |
| 15 | `src/wire_cell.rs` | Modified | 1 | **(1) R0 mechanical build restoration** |
| 16 | `src/zdil/aggregation.rs` | Modified | 1 | **(1) R0 mechanical build restoration** |
| 17 | `src/zdil/types.rs` | Modified | 1 | **(1) R0 mechanical build restoration** |
| 18 | `Cargo.lock` | Untracked (new) | — | **See "Needs a decision" below — not classified 1–4 outright** |
| 19 | `tests/sec_downgrade_01_handshake_tests.rs` | Untracked (new) | — | **(2) Critical 1 security remediation** |
| 20 | `docs/migration/R0_BUILD_RESTORATION_CHECKPOINT.md` | Untracked (new) | — | **(3) Documentation for R0/Critical 1** |
| 21 | `docs/migration/R0_REMEDIATION_LEDGER.md` | Untracked (new) | — | **(3) Documentation for R0/Critical 1** |
| 22 | `docs/migration/SECURITY_RUNTIME_REMEDIATION_PLAN.md` | Untracked (new) | — | **(3) Documentation for R0/Critical 1** — see note below |
| 23 | `docs/migration/CRITICAL_HANDSHAKE_DOWNGRADE_REMEDIATION_REPORT.md` | Untracked (new) | — | **(3) Documentation for R0/Critical 1** |

No file was deleted (`git diff HEAD --summary` shows zero deletions).

**Note on item 22**: `SECURITY_RUNTIME_REMEDIATION_PLAN.md` is a planning document that
*discusses* all three Critical findings (1, 2, and 3), produced under an explicitly-scoped
"planning only, no code changes" instruction earlier in this session. It contains **zero
code** and authorizes no implementation on its own — it is the document that subsequently
led to Critical 1 being implemented, with Critical 2 and Critical 3 explicitly deferred
within its own text. Classified as documentation, not as evidence of Critical 2/3
*implementation* (there is none — see the verification section below).

### `src/node_loop.rs` per-hunk breakdown

This file has hunks in both category (1) and category (2); it is listed as "Mixed" above
because a single-category label would misrepresent it.

| Hunk (original line) | Change | Classification |
|---|---|:---:|
| `@@ -1462,7 +1462,7 @@` | `check_and_update(...).is_err()` → `!check_and_insert(...)` (Blocker #2, named R0 build blocker — restores the real `SlidingReplayWindow` API) | **(1) R0 mechanical** |
| `@@ -1839,7 +1839,16 @@` | `send_fallback_0x30!("no cert")` → hard discard (`eprintln!` + `continue`) | **(2) Critical 1** |
| `@@ -1864,7 +1873,14 @@` | `send_fallback_0x30!("cert expired")` → hard discard | **(2) Critical 1** |

---

## Unexpected / unrelated changes

**None found.** Every hunk in the diff was traced to either a specific, previously-documented
R0 build blocker (named in `R0_BUILD_RESTORATION_CHECKPOINT.md`/`R0_REMEDIATION_LEDGER.md`)
or the Critical 1 handshake-downgrade fix (documented in
`CRITICAL_HANDSHAKE_DOWNGRADE_REMEDIATION_REPORT.md`). No hunk was found that lacks a
traceable justification in the prior session's own documentation. Specifically checked and
ruled out:

- No hunk touches wire-format byte layout, cell geometry, or cryptographic algorithm choice
  (the `transport.rs`/`tls_transport.rs`/`quic_transport.rs` hunks are a pure symbol rename,
  `CELL_SIZE` → `CELL_TOTAL_LEN`, same numeric value 1320 throughout — verified every
  occurrence in the diff carries the identical literal value).
- No hunk in `src/daemon.rs` or `src/node_loop.rs` touches any line outside the specific
  3-guard / 2-discard pattern documented in the Critical 1 report — confirmed by listing
  every `@@` hunk header for both files (6 hunks total between them, all six independently
  accounted for above).
- No hunk in `src/zdil/aggregation.rs` or `src/zdil/types.rs` adds a new caller, a new
  `pub` re-export consumed elsewhere, or any change beyond what's needed to satisfy a
  specific compiler error (`Sized` bound, missing `Default` impl) — both already-flagged R0
  compile blockers, both fixes confirmed to touch only the failing function/derive itself.

## Verification checklist

| Check | Result | Evidence |
|---|---|---|
| No Critical 2 (privacy log leakage) changes | **Confirmed absent** | `git diff HEAD --stat -- src/obs.rs src/observability.rs` → empty. None of the flagged leak call sites (`node_loop.rs` `from=`/`dest=`/`cid=` lines, `daemon.rs:2803-2804`) appear in any hunk. |
| No Critical 3 (V3 runtime selection) changes | **Confirmed absent** | `git diff HEAD --stat -- src/guard.rs src/node_ads.rs` → empty. `daemon.rs`'s `use_tls` decision (~line 1970) and `build_one_circuit_v3` (starts line 4125) are outside all three modified hunk ranges (3913, 4307/4321, 4532/4558) — no overlap. |
| No ZDIL production wiring | **Confirmed absent** | `grep -c "zdil" src/node_loop.rs src/daemon.rs` → `0` for both files. The two touched ZDIL files (`aggregation.rs`, `types.rs`) received compile-only fixes with no new caller added; `main.rs`'s new `mod zdil;` declaration (R0, not this session) makes the module compile into the binary but adds no call site — same conclusion independently reached in `R0_REMEDIATION_LEDGER.md`. |
| No legacy deletion | **Confirmed absent** | `git diff HEAD --stat -- src/packet.rs src/sphinx.rs src/reply.rs src/pq_kdf.rs` → empty; `git diff HEAD --summary` shows zero file deletions anywhere. Note: the `send_fallback_0x30!` macro *invocations* were removed from the active `0x31` handler as the Critical 1 fix itself — this is a downgrade-fallback code path inside the current handshake handler, not deletion of a legacy protocol module (`sphinx.rs`/`reply.rs`/`packet.rs`/`pq_kdf.rs`, all untouched); the macro's own definition is left in place, unreferenced, exactly as documented in the Critical 1 report §11. |
| No transport redesign | **Confirmed absent** | All `transport.rs`/`tls_transport.rs`/`quic_transport.rs` hunks are the single `CELL_SIZE`→`CELL_TOTAL_LEN` rename (identical value); no trait signature, type, or transport-selection logic changed. |
| No ADR changes | **Confirmed absent** | `git diff HEAD --stat -- document/decisions/` → empty. |

---

## The one item needing an explicit decision: `Cargo.lock`

`Cargo.lock` is untracked and new. It was generated incidentally by `cargo check`/`cargo
test` runs during R0 and reflects the `kem = "=0.3.0-pre.0"` pin added to `Cargo.toml`
(confirmed: `grep -A2 'name = "kem"' Cargo.lock` shows `version = "0.3.0-pre.0"`, matching
the fix). It is not itself a source-code change and doesn't fall cleanly into categories
1–4:

- It is not "unrelated" — it is a direct, mechanical *consequence* of the R0 `Cargo.toml`
  dependency pin (category 1).
- It was never explicitly decided, in any prior session document, whether this repository
  should commit a `Cargo.lock` at all. The independent audit (§14, §21) flagged the
  **absence** of a committed lockfile as itself a reproducibility defect (CI resolves
  dependencies fresh every run). Committing this file would directly close that specific
  gap and make the `kem` pin's fix durable against future crates.io publishes; **not**
  committing it leaves the same category of risk the audit already flagged (a future
  unlocked resolve could again drift onto an incompatible transitive version, for `kem` or
  any other dependency).
- This is a judgment call outside this audit's read-only scope to make unilaterally —
  flagged here rather than defaulted either way.

---

## Final recommendation

**SAFE TO COMMIT**

Every changed hunk traces cleanly to either an already-documented R0 build-restoration fix
or the already-documented Critical 1 handshake-downgrade remediation. No unexpected or
unrelated change was found. No Critical 2 or Critical 3 code exists in the working tree. No
ZDIL production wiring, legacy-module deletion, transport redesign, or ADR change is
present. The diff is fully accounted for by the session's own prior reports.

**One open item, not a blocker**: decide whether `Cargo.lock` should be included in the
commit (see previous section) before finalizing the commit's file list.
