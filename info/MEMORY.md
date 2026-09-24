# MEMORY — Working State

Snapshot for whoever picks this up next. Derived at commit `6b715ef`, 2026-09-20.

---

## 1. Where things stand

**Current phase: post-V3-migration consolidation, with an active legacy-retirement audit
and a red build on `main`.**

The V3 data plane is built, tested, and running on a live testnet. The directory-authority
stack (PG-5) reached a production-capable form in September 2026. What remains is
retiring the classical/Sphinx paths that still coexist with V3, and closing gaps that
audits surfaced.

| Position | State |
|---|---|
| Branch | `claude/zero-protocol-v3-audit-8kxac9` |
| HEAD | `6b715ef318467bad1e344d9f7cb012c5c56224b3` |
| Working tree | Clean, in sync with `origin` |
| `main` | At `7424903`; **CI red** |
| History | 74 non-merge commits, 2026-08-16 → 2026-09-19 |
| PRs | 18, all closed. **0 open** |
| Issues | **0**, open or closed |

## 2. Done

- **V3 data plane** — `wire_cell` (1320 B cells, version `0x30`), `onion_fwd` (Adiantum),
  `onion_bwd` (ChaCha20 + XChaCha20-Poly1305), `handshake_engine`/`handshake_runtime`
  (hybrid X25519 + ML-KEM-768). ~118 tests.
- **V3 return data plane** — commit `4315007` (2026-08-17); general TCP/UDP return path
  `a3970a7` (2026-08-19).
- **TCP routed through V3 circuits** — PR #7 / `6a1c9e1`, closing the direct-to-exit bypass.
- **Relay-mediated EXTEND** — client dials only its Guard; each relay resolves the next hop
  from its own verified consensus (ADR 0028; `README.md` §2 correction dated 2026-09-02).
- **PG-5 authority stack** — Admin DA + Trust Anchors + merger, persistence, multi-process
  trust threshold (`a3179db`, `4e411e8`).
- **Authenticated relay descriptor publication** — ADR 0034, `bc7ae76`, including the
  `authority-live` feature and fail-closed admission roster.
- **Consensus chain continuity** — `prev_hash` propagation fixed, `0034e3c`.
- **Revocation reconciliation** — revoked relays now excluded at vote time, `e0018c8`.
- **Legacy V2/Sphinx dependency audit** — complete; findings feed [TASKS.md](./TASKS.md) Phase 3.
- **Unused dependency removal** — `6b715ef`.

## 3. Mid-flight — exactly where it stopped

### 3.1 Legacy retirement, Batch 2 — not started, gated

The audit produced a sequenced plan. **Batch 1 is done** (`6b715ef`). **ADR-P01 itself
is now decided** (`document/decisions/0037-flip-require-v3-default.md`): `require_v3`
defaults to `true`; `require_v3=false` remains fully supported as an explicit opt-out.
That decision did **not** retire the classical data plane — **Batch 2 (the actual
retirement) is still blocked**, now on three specific items rather than the open
question: (1) the CLI subcommands' fate (§3.2 below, still deferred), (2)
`node_loop.rs`'s relay-side `MSG_SPHINX` dispatch has no opt-out and deployed-client
population is unknown, (3) `pq_kdf.rs`'s live callers outside the classical path.

- **Stopped at (superseded):** the question in [DECISIONS.md](./DECISIONS.md) ADR-P01 —
  is `require_v3=false` still supported? Now answered: yes, as an explicit opt-out.
- **First blocker if the answer is "retire it":** `src/hs_relay.rs:309,320` calls
  `sphinx::derive_relay_reply_key` and `sphinx::compute_reply_mac`. Those two functions
  must be re-homed before `src/sphinx.rs` can be deleted.
- **Files Batch 2 would touch:** `src/daemon.rs` (ping else-branch, the `level >= 3`
  Sphinx send block, cover-traffic block, `MSG_SPHINX_REPLY` inbound auth,
  `store_relay_reply_key`) and `src/node_loop.rs:3391`/`:3528` (the two Sphinx dispatch
  branches). **Not** the `MSG_CELL`/`MSG_RELAY` branches — those also serve
  `hs_relay::handle_relay_payload`.

### 3.2 `zero client` / `zero demo` / `zero sphinx` CLI removal — deferred

- **Stopped at:** a scoping correction. The original plan described `src/client.rs` as
  backing only `zero client`. It actually backs **three** CLI subcommands via three call
  sites — `src/main.rs:801` (`zero client`), `:839` (`zero sphinx` →
  `client::run_sphinx_demo`), and `:1677` inside `run_demo` (`zero demo`).
- **Confirmed safe context:** neither `src/daemon.rs` nor `src/node_loop.rs` calls
  anything in `src/client.rs`; it is purely a CLI/demo layer.
- **Awaiting:** a decision on whether those three subcommands are still wanted.

### 3.3 Already landed from that workstream

`042c59a` removed the `sphinx::self_test()` call site from the `zero sphinx` arm. The
function itself remains in `src/sphinx.rs:514` with its own unit test — intentionally.

### 3.4 Diversity policy landed; HS dependency documented but not re-homed

**Current state, as of this update:**

- **Diversity refactor landed** (ADR 0035, `Status: Proposed`): the `/16`/`/32` subnet
  bypass (`ZERO_V3_TEST_ALLOW_SAME_SUBNET`) now requires the `testnet-unsafe-diversity`
  Cargo feature (not in `default`) in addition to the env var — a normal build cannot
  bypass Rule 3 under any runtime configuration. `same_subnet` deduplicated into
  `src/net_prefix.rs` (mask arithmetic, named constants), both `path_selection.rs` and
  `directory.rs` delegate to it. Primary finding, not a footnote: ADR 0013 Rules 4/5
  (AS, hosting-provider isolation) are **structurally vacuous** — no code anywhere
  populates `network_attribution` with real data
  (`src/dirauth/dev_pg5_process.rs:4438`, `vote.rs:215` hardcode it empty). Rule 3
  (subnet) is the only diversity property currently enforcing anything.
- **A separate gap found and fixed in the same change:** a guard set built while the
  override was active could persist to `~/.zero/guard_set.json` and be silently
  reused by a later, non-`testnet-unsafe-diversity` build — `guard::load_set()`
  previously performed zero diversity re-validation. Now fixed: `load_set()`
  re-runs `DiversityValidator::check_diversity` pairwise on every load and
  returns `None` (discard) on any violation, which every existing caller already
  treats as "build a fresh set" — no other code change needed. ADR 0035 §5; see
  [TASKS.md](./TASKS.md) task 22 (now implemented, not blocked).
- **HS's `sphinx.rs` dependency is now formally documented, not just found.**
  `src/hs_relay.rs:309,320` unconditionally call `sphinx::derive_relay_reply_key`/
  `compute_reply_mac`, independent of `require_v3` entirely. ADR 0036 (`Proposed`)
  proposes relocating exactly these two functions to a new module — a move, not a
  redesign. **No code implementing ADR 0036 exists.** This is deliberate: the ADR
  requires its own, separate approval before any `hs_relay.rs` change is made.
  `document/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md` §13 (hidden services) was
  corrected to state this dependency plainly — it previously implied HS was already
  independent of the classical data plane.
- **Unchanged by this work:** at the time of this diversity/ADR-0036 update,
  `require_v3` still defaulted to `false` (`src/config.rs:122`). **Since superseded by
  ADR 0037** — `require_v3` now defaults to `true`, `require_v3=false` remains a
  supported explicit opt-out. `src/sphinx.rs` is still fully load-bearing (`zero client`/
  `demo`/`sphinx` CLI, `daemon.rs`'s classical send/ping/cover, `node_loop.rs`'s
  MSG_SPHINX dispatch, and formally documented as `hs_relay.rs`'s dependency too);
  nothing under `src/` was deleted by either change.

## 4. Gotchas

**Build and test**

- **Three test commands, three different scopes.** `--lib` = 641, `--bin zero` = 854,
  `tests/` ≈ 1,780. CI runs only `--lib`. If you "verify" a change with `cargo test --lib`
  you have not touched `daemon.rs`, `node_loop.rs`, or `deep_tests.rs`.
- The release build emits **323 warnings**; most are dead code. `clippy --bin zero` does
  not deny warnings, so new ones hide in the noise.
- `cargo test --release --lib` and `--bin zero` each take ~9 s once built. A cold release
  build is ~1–2.5 min.

**Dependencies**

- `kem = "=0.3.0-pre.0"` is pinned **exactly** on purpose (`Cargo.toml:49-56`). The caret
  range resolves to an API-incompatible stable `kem 0.3.0`. Do not relax it.
- `rand_core = "0.6"` is pinned to match what `rand 0.8` pulls in — not the 0.10 line that
  also appears transitively (`Cargo.toml:61-68`).
- `adiantum` and `aes` are used by `src/onion_fwd.rs` **only**; they are V3-core, not
  leftovers.

**Environment and config**

- `require_v3` defaults to **true** (ADR 0037). Testing "the classical path" now
  requires an explicit `require_v3 = false` in `config.toml` or `ZERO_REQUIRE_V3=0` —
  omitting it silently exercises the V3 path instead.
- `ZERO_REQUIRE_V3` is one-directional: only `"1"`/`"true"` enable it; it can never
  disable a persisted `true` (`src/config.rs:186-191`).
- `ZERO_V3_TEST_ALLOW_SAME_SUBNET=1` exists because the testnet's Mix1/Mix2/Exit share
  `204.168.0.0/16`. Without it, `select_path_require_v3` correctly refuses to build a
  4-hop L3 path. This is working security policy, not a bug.
- `dev-fixtures`, `payments_bprime`, and `authority-live` are all off by default, and
  `dev-fixtures` + `authority-live` must never be combined in a deployed binary.

**Process**

- `spec/` is normative and outranks every other document, including the architecture doc.
- No `spec/` change without an ADR (`CLAUDE.md` rule 2); test vectors before
  implementation (rule 3).
- The privacy log gate is real and will fail your build:
  `scripts/check_privacy_log_fields.sh` greps `src/` for
  `\b(from|peer|dest|dst|cid|circuit_id|upstream|downstream)=\{`. Use `src/obs.rs`'s
  argument-free helpers.

## 5. Doc/code drift

Where documentation and code disagree. **Code wins**; these are doc bugs.

| # | Drift | Status |
|---|---|---|
| 1 | `CLAUDE.md:10-13` names its sources of truth as `docs/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md`, `docs/migration/INVENTORY.md`, and `docs/decisions/`. **All three paths are MISSING.** The real files are under `document/` — `document/architecture/…`, `document/migration/INVENTORY.md`, `document/decisions/` — all verified present. | **Open** — [TASKS.md](./TASKS.md) task 16 |
| 2 | There is **no `ARCHITECTURE.md`** anywhere in the repository, despite external references to one. The canonical document is `document/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md`. | **Open** (naming ambiguity) |
| 3 | `README.md` previously claimed `sphinx.rs` "no longer exists". **This has been FIXED** — the current README states plainly that `sphinx.rs` "does still exist… and remains load-bearing", naming its live callers. | **Resolved**, as of the 2026-09-18 README |
| 4 | Eight ADRs (0019–0026) specify ZDIL as an adopted subsystem. The runtime references it **4 times**, all type-signature parameters, with ~115 dead-code warnings. Docs describe a system the code does not use. | **Open** — [DECISIONS.md](./DECISIONS.md) ADR-P02 |
| 5 | ADR 0034 originally claimed revocation was handled by the consensus `revocations[]` field. Commit `e0018c8` found that field "never actually wired up" and corrected the ADR. | **Resolved** by `e0018c8` |
| 6 | `version2/` (~120 files, separate `ADR-00N` series incl. `ADR-005-sphinx-packet-construction.md`) has no status banner saying whether it is historical or live. | **Open** — [TASKS.md](./TASKS.md) task 17 |
| 7 | `package.json` advertises `"lint"` and `"build"` scripts that are `console.log` no-ops always reporting success. | **Open** — [TASKS.md](./TASKS.md) task 18 |
| 8 | `CLAUDE.md` rule 5 forbids long-lived dual paths; the repository ships two (arguably three) coexisting data planes in every binary. | **Partially resolved** — ADR-P01's default-value question answered by `document/decisions/0037-flip-require-v3-default.md` (`require_v3` now defaults to `true`); the dual paths themselves still coexist (classical remains a supported opt-out), retirement still blocked on TASKS.md task 13's three items |
| 9 | `document/BINARY_DISTRIBUTION_AND_INSTALLER_GUIDE.md` disagrees with the real installers; commit `42a033b` added a status banner rather than reconciling. | Acknowledged in-repo |

## 6. Next 3 tasks

1. **Get `main` green.** Land `6b715ef` onto `main` and confirm `cargo-audit` clears.
   Then diagnose `cargo-deny` separately — it may or may not share the same cause.
   ([TASKS.md](./TASKS.md) tasks 1–2)
2. **Make CI test what ships.** Add `cargo test --bin zero` (+213 tests) and a `tests/`
   integration step (+~1,780). Expect the integration step to need runner tuning for
   sockets and multi-process stacks. ([TASKS.md](./TASKS.md) tasks 3–4)
3. **ADR-P01 answered** — `document/decisions/0037-flip-require-v3-default.md` flips
   `require_v3`'s default to `true`; `require_v3=false` remains a supported opt-out. The
   legacy-retirement programme ([TASKS.md](./TASKS.md) task 13) is no longer blocked on
   this open question, but is not itself done — it now has three specific, unblocked
   items to work through instead.

## 7. Open questions for the maintainer

1. **`require_v3=false` — keep or retire? Answered: keep, as an explicit opt-out** (ADR
   0037; default flipped to `true`). [TASKS.md](./TASKS.md) Phase 3's remaining tasks are
   unblocked by this but not yet done.
2. **ZDIL — wire it, mark it dormant, or remove it?** Eight ADRs currently describe an
   unused subsystem.
3. **Hidden services — what is the V3 migration path?** Needs an ADR before code, and it
   blocks deleting `src/sphinx.rs`.
4. **`version2/` — historical or live?** Affects whether its 29 ADRs still bind.
5. **`zero client` / `zero demo` / `zero sphinx` — still wanted?** They are the only
   consumers of `src/client.rs`.
6. **Why was the Strix CI scan removed** (`ff14ab9`)? No rationale is recorded, and
   security scanning now rests entirely on two currently-failing gates.
7. **Does the `CLAUDE.md` acceptance test exist?** ">99% of payload bytes differ between
   two consecutive links." Not identified by name during derivation. If it does not
   exist, the repo's own stated proof-of-correctness is unexecuted.
8. **Should binary-only modules move into the library** so the two targets stop diverging?

---

## 8. Derivation caveats

Evidence gathered by direct inspection at `6b715ef`. Three background research agents
failed mid-run on a rate limit, so the following were **not** exhaustively covered and
are marked `UNKNOWN` where they appear:

- A full read of all 337 markdown files — load-bearing docs were read; `docs/migration/`
  (81 files), `zero_features/` (46), and `version2/**` (~120) were indexed, not deep-read.
- A per-module test-count table.
- Individual verification of every untrusted-input surface's validation.
- Whether each production-region `.unwrap()`/`.expect()` sits on a real packet-handling
  path.
