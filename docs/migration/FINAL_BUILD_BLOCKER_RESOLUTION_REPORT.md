# Final Build Blocker Resolution — `ReputationStore::record_handshake_err`

**Baseline:** `b2860aa` (`refactor(cleanup): remove dead legacy support modules`)
**Scope:** resolve, or definitively determine it cannot be safely resolved without inventing policy, the sole remaining `cargo check --bin zero` blocker. No source was modified this session — see §4–5 for why.

---

## 1. Original blocker

`cargo check --bin zero` fails with 2 identical errors:

```
error[E0599]: no method named `record_handshake_err` found for mutable reference `&mut ReputationStore` in the current scope
```

at `src/daemon.rs:3978` (inside `build_one_circuit`'s V3-opportunistic branch) and `src/daemon.rs:4351` (inside `build_one_circuit_v3`, the always-V3 builder), both in the `Err(e)` arm of `client_handshake_v3(...).await`, immediately before a hard `return Err(...)` with no fallback to a legacy handshake.

## 2. Historical origin

`git log --all --oneline -S "record_handshake_err" -- src/reputation.rs src/daemon.rs` (re-run this session, pathspec-restricted to the two files that actually matter — see §3.4 for why the unrestricted form is misleading) returns exactly one commit: `5c1e873` (`feat(v3): integrate V3 protocol handshake runtime`), which introduced both call sites. That commit's diff of `src/reputation.rs` is empty — it added the calls but never added the method. Confirmed a genuine original implementation gap, not a regression or something implemented and later deleted.

## 3. Policy evidence found (Step 1 — fresh, independent search this session)

### 3.1 ADRs, architecture, spec

```
grep -rliE "record_handshake_err|handshake.{0,20}(reputation|penalty|delta)|DELTA_HANDSHAKE" document/decisions/ document/architecture/ spec/
```
→ **zero matches.** No ADR, the architecture document, or any spec file mentions handshake-failure reputation scoring anywhere. ADR-0011 (`probation-first-seen.md`), the ADR most plausibly adjacent (reputation-related, Accepted), was read in full — it concerns DirAuth-attested relay age for probation exclusion, not per-event score deltas; zero mentions of `handshake`, `penalty`, or `delta`.

The architecture document's own freeze-tier classification (line 1316) explicitly lists *"reputation constants"* under the **Versioned** tier, alongside padding rates, path lengths, mix delay, stake minimums, and reward weights — i.e., by the architecture's own design, there is no single "correct" frozen number for this to have specified in the first place.

### 3.2 `src/reputation.rs` — existing constants and sibling events

```
DELTA_HANDSHAKE_OK = 2.0   (record_handshake_ok — no counter increment, no blacklist check)
DELTA_CIRCUIT_OK   = 1.0   (record_circuit_success)
DELTA_CIRCUIT_FAIL = -10.0 (record_circuit_failure — increments `failures`, calls check_blacklist)
DELTA_TIMEOUT      = -5.0  (record_timeout — increments `timeouts`, calls check_blacklist)
DELTA_REPLY_OK     = 1.0 + latency-tier bonus/penalty
```

No `DELTA_HANDSHAKE_ERR` or equivalent constant exists. `CircuitOutcome` (the enum `record_circuit_outcome` dispatches on) has exactly three variants — `Success`, `Failure`, `Timeout` — no fourth "handshake failed" variant was ever added as a hook point. The two existing failure-class deltas use two *different* magnitudes (−5.0 vs. −10.0) for two different severities, with no textual rule for which a handshake failure should match — confirmed identical to the prior investigation's finding.

### 3.3 Configuration / tunable mechanism (new to this session's search, per Step 3's specific instruction)

```
grep -rliE "delta_|reputation" --include="*.toml" .   → zero matches
grep -n "config|Config|env::var|from_toml|toml::" src/reputation.rs   → one match, unrelated (HOME env var for the legacy file path)
```

**`reputation.rs` has no configuration-loading infrastructure at all.** Every `DELTA_*`/`SCORE_*` constant is a hardcoded Rust `const`, not read from `PARAM_DEFAULTS`, a TOML file, an environment variable, or any other tunable source at runtime. This directly answers this task's Step 3: there is no existing tunable/configuration mechanism to attach a "handshake failure penalty = explicitly configured value" to. Building one now would require deciding (a) what value applies when unconfigured — an arbitrary default, explicitly forbidden by this task — or (b) making configuration mandatory, which changes `zero` binary startup/failure behavior in a new way that is itself a product decision, not an implementation detail. Either path is out of scope.

### 3.4 Git history — full re-verification

An unrestricted `git log --all -S "record_handshake_err"` (no path filter) returns 15 commits, which at first glance looks like new evidence beyond the prior investigation's single-commit finding. Re-running the same search restricted to the two files where the string can actually appear in source (`-- src/reputation.rs src/daemon.rs`) collapses this back to exactly one: `5c1e873`. The unrestricted list is an artifact of `-S` scanning every file changed by each commit across the whole tree (including this engagement's own migration-report commits, which mention the string in prose) — not evidence of additional implementation history. No branches or tags exist beyond `main`/`claude/zero-protocol-v3-audit-8kxac9`, so there is no alternate-branch history to check either.

### 3.5 Tests and operational docs

`tests/runtime{2,3,4,5}_*.rs` header comments each independently note this as *"a pre-existing, deferred `record_handshake_err` gap from RUNTIME-1"* — documentation of the gap's existence, not a specification of its resolution. No test file asserts an expected penalty value. No operational/runbook documentation exists under `document/` for reputation policy at all (`find document -iname "*reputation*"` → empty).

### 3.6 Conclusion of Step 1

**No authoritative source anywhere — ADRs, architecture, spec, git history restricted to the real call sites, tests, or a configuration mechanism — specifies the exact behavior or magnitude for a V3 handshake failure's reputation impact.** This fully reproduces the prior investigation's finding; this session's search was independent and turned up nothing new.

## 4. Exact reputation semantics

**Partially recoverable, not fully.** By clear analogy to `record_circuit_failure`/`record_timeout`'s shared pattern, the *shape* of a correct implementation is not in question: negative `adjust()` delta, a counter increment on a `ReputationEntry` field, a `check_blacklist()` call, a before→after diagnostic log. What cannot be recovered from any authoritative source is:

1. **The exact penalty magnitude** — `-5.0` (timeout-equivalent), `-10.0` (circuit-failure-equivalent), and a distinct new constant are all textually defensible; none is specified.
2. **Which counter it increments** — `ReputationEntry` has `successes`/`failures`/`timeouts`; a V3 handshake failure is not literally any of these (it's not a full circuit failure, not a timeout), and no field named for it exists.

Per this task's own Step 2 instruction, generalizing either sibling constant "because it looks similar" is explicitly disallowed, and per Step 3, no configuration escape hatch exists that would let this be decided later without a policy choice now.

## 5. Implementation

**None made.** Step 4 is conditional on Step 3 resolving to a specified policy; it did not. Per Step 3's explicit branch: *"If that would itself require a product/policy decision: STOP and classify: REPUTATION POLICY DECISION REQUIRED. Do not create an arbitrary default."* Choosing any of `-5.0`, `-10.0`, a new constant, or building an unconfigured-default config mechanism would each independently constitute inventing the exact policy this task instructs against inventing.

## 6. Tests

None added — there is no implementation to test. The existing sibling-event tests (`record_handshake_ok`, `record_circuit_failure`, `record_timeout`) are unaffected and untouched.

## 7. Binary build result

| Check | Result | vs. `b2860aa` baseline |
|---|---|---|
| `cargo check --lib` | Clean, 54 warnings | Identical |
| `cargo check --bin zero` | **2 errors, both `record_handshake_err` not found** (`daemon.rs:3978`, `daemon.rs:4351`), 60 warnings | **Identical** — unchanged, as expected since no source was modified |

## 8. Full test result

`cargo test --all-targets` cannot proceed past the same `cargo check --bin zero` blocker (cargo builds the `zero` binary as part of the workspace regardless of which test target is requested) plus the separate, pre-existing, out-of-scope ZDIL test-compile failure (`tests/phase1i_zdil_adversarial_simulation_tests.rs`, documented in `PRE_COMMIT_FINAL_LEGACY_CLEANUP_AUDIT.md` §5) — both unrelated to this investigation and untouched this session.

The 11 established regression suites were re-run via the direct-rustc-against-`libzero_protocol.rlib` technique (the only way to execute them while the bin blocker persists):

| Suite | Result |
|---|---|
| Critical-1 | 13/13 pass |
| Critical-2 | 10/10 pass |
| C3-1 | 9/9 pass |
| C3-2 | 18/18 pass |
| C3-5/6/7 | 21/21 pass |
| Runtime-2 | 10/10 pass |
| Runtime-3 | 10/10 pass |
| Runtime-4 | 18/18 pass |
| Runtime-5 | 20/20 pass |
| Hidden-Service Security Hardening | 9/9 pass |
| Hidden-Service Master Phase | 15/15 pass |
| **Total** | **153/153 — identical to established baseline, zero regressions** |

## 9. Clippy result

Not re-run beyond what is already documented for this exact baseline in `PRE_COMMIT_FINAL_LEGACY_CLEANUP_AUDIT.md` §5 (143 pre-existing lib style-lint errors under `-D warnings`, 71 pre-existing ZDIL test-compile errors under `--all-features` — neither referencing `reputation.rs`/`daemon.rs`'s `record_handshake_err` call sites). Since no source changed this session, that result is unchanged and was not redundantly re-run in full.

## 10. Remaining unrelated blockers

Unchanged, none newly discovered, none touched this session:

1. `tests/phase1i_zdil_adversarial_simulation_tests.rs` — pre-existing ZDIL test-compile break (`DirAuthKnowledgeAggregator::new` and others), unrelated to reputation, "do NOT modify ZDIL" per this engagement's standing rule.
2. Clippy `-D warnings` — 143 pre-existing style-lint errors across the codebase, none in `reputation.rs`/`daemon.rs`'s handshake-error paths.
3. The 10 ADR-scoped dead-code clusters classified `PRODUCT DECISION REQUIRED` in `FINAL_LEGACY_CODE_CLEANUP_COMPLETION_REPORT.md`.
4. Hidden-service V3 architecture question, `RUNTIME-6_HIDDEN_SERVICE_V3_ARCHITECTURE_DECISION.md` — unrelated, untouched.

## 11. Security verification

No source was modified, so every property is verified by absence of change:

- **No handshake downgrade reintroduced** — `git diff b2860aa` for this session is empty; `daemon.rs`'s fail-closed `Err(e) => { ...; return Err(...) }` structure (no fallback to legacy handshake) is byte-for-byte unchanged.
- **No reputation bypass** — `reputation.rs` unchanged; `record_handshake_err` remains unimplemented, meaning the two call sites still fail to compile rather than silently no-op or bypass scoring. (A stub that let the build pass by doing nothing would itself be a worse outcome than the current hard compile failure — not attempted.)
- **No privacy logging regression** — no logging code touched; `check_blacklist`'s existing node-id-only diagnostic format (no client IP, no circuit ID, no payload) is unchanged.
- **No V3 cryptographic behavior changed** — `sphinx.rs`, `pq_kdf.rs`, `packet.rs`, `wire_cell.rs`, transcript binding: zero diff.
- **V3 fail-closed behavior remains intact** — both call sites still hard-`return Err(...)` on handshake failure with no downgrade path; this session did not alter that control flow in any way, since it made no changes at all.

---

## FINAL STATUS

**REPUTATION POLICY DECISION REQUIRED**

Specifically: **what penalty magnitude (and which `ReputationEntry` counter, if any) a fail-closed V3 handshake failure should apply.** This session performed an independent, from-scratch re-search of every source class Step 1 named (ADRs, architecture, `reputation.rs`, restricted git history, tests, configuration, operational docs) and found no new evidence beyond what `FINAL_BUILD_BLOCKER_INVESTIGATION.md` already established. It additionally evaluated, per this task's Step 3, whether an existing tunable/configuration mechanism could carry this value without an implicit default — none exists, and building one now would itself be a policy decision (what happens when unconfigured) rather than an implementation detail. No arbitrary default was created. Once a value is chosen by whoever owns reputation-scoring policy (a Versioned-tier, not Frozen-tier, decision per the architecture's own classification — not requiring a new ADR in the hidden-service-decision sense, just an explicit product call), the fix is mechanical: one method on `ReputationStore` following the exact `record_circuit_failure`/`record_timeout` pattern, resolving both `daemon.rs` call sites in one edit.
