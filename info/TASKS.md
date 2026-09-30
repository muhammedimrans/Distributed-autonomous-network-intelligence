# TASKS — Partially Implemented and Not Started

Buckets **C** (partially implemented: stub, unwired, or half-connected) and **D**
(not started: referenced in docs but absent from code), derived at commit `6b715ef`.

**Priority key:** P0 = blocks correctness, security, or the build. P1 = blocks a
documented capability. P2 = hygiene or deferred scope.

**Note on evidence sources:** this repository has **0 GitHub issues** and **0 open PRs**
(verified via API at derivation time), so no task below can cite an issue number. All
evidence is file:line, commit SHA, or CI run ID.

Also relevant: the tree contains **zero** `TODO`, `FIXME`, `HACK`, `XXX`,
`unimplemented!()`, or `todo!()` markers, and **zero `#[ignore]`d tests**. The tasks
below were derived from dead-code analysis, wiring checks, feature gates, and CI state —
not from in-code markers.

---

## Phase 1 — Red build and unguarded regressions (P0)

| # | Task | Priority | Status | Evidence |
|---|---|---|---|---|
| 1 | Fix the two failing CI gates on `main`: `cargo-deny` and `cargo-audit` | P0 | Not started on `main`; likely fixed on branch | CI run `35385298547` (#55, `7424903`, 2026-09-18) — `cargo-deny` and `cargo-audit` jobs conclusion `failure`; 7 other jobs pass. Last green: run #54 (`e0018c8`) |
| 2 | Land commit `6b715ef` (removes `rustls-pemfile` / RUSTSEC-2025-0134) onto `main` and confirm it turns `cargo-audit` green | P0 | Committed on `claude/zero-protocol-v3-audit-8kxac9`, not on `main` | `6b715ef`; `SECURITY_AUDIT_LOG.md:58` |
| 3 | Make CI run the integration suite — ~1,780 test functions across 128 `tests/*.rs` files currently never execute in CI | P0 | Not started | Every CI test step is `cargo test --lib` (`.github/workflows/ci.yml`); `--lib` excludes integration crates |
| 4 | Make CI test binary-only modules — 213 tests invisible to `cargo test --lib`, including all of `daemon.rs`, `node_loop.rs`, `deep_tests.rs` | P0 | Not started | Measured: `cargo test --release --lib` = 641 passed; `cargo test --release --bin zero` = 854 passed. `src/lib.rs` 69 modules vs `src/main.rs` 88 |
| 5 | Verify each production-region `.unwrap()`/`.expect()` on a packet-handling path against the `CLAUDE.md` hot-path ban | P0 | Not started | `src/sphinx.rs` 11, `src/onion_fwd.rs` 4, `src/wire_cell.rs` 1, `src/handshake_engine.rs` 1 in production regions |

## Phase 2 — Unwired and half-connected subsystems (P1)

| # | Task | Priority | Status | Evidence |
|---|---|---|---|---|
| 6 | Decide ZDIL's fate: wire it into the runtime or mark it explicitly dormant. Eight ADRs describe it; the runtime barely references it | P1 | Partially implemented, effectively unwired | Only **4** references to `zdil::` from outside `src/zdil/` — all type-signature parameters (`src/traffic_shaping.rs:122,130`; `src/transport_selector.rs:132,160`). ~115 dead-code warnings across 8 `src/zdil/*` files. ADRs 0019–0026 |
| 7 | Implement V3 cover traffic — V3-ready circuits currently receive **none** | P1 | Not started (V3 side); classical side works | `src/daemon.rs:3290-3303` skips cover for `is_v3_ready()` circuits; `traffic_shaping::ChaffGenerator` is never called outside its own unit tests |
| 8 | Implement the dedicated `WirePacketType::Loop` relay/exit turn-around; health pings currently substitute an ICMP echo | P1 | Not started | `src/daemon.rs:747-764` documents the substitution and that bespoke Loop-cell logic was judged out of scope |
| 9 | Complete or gate `authority-live` — it ships production-path code that no CI job builds | P1 | Partially implemented | `Cargo.toml:35-44`; 7 dead-code warnings in `src/dirauth/relay_admission.rs`; CI build job covers default + `dev-fixtures` only |
| 10 | Reduce the 323 release-build warnings, or deny them, so new dead code is visible | P1 | Not started | `cargo build --release --bin zero` → 323 warnings; `clippy --bin zero` lacks `-D warnings` |

## Phase 3 — Legacy retirement (P1/P2, sequenced)

Derived from the Legacy V2/Sphinx Runtime Audit performed against this tree. **These are
sequenced and gated — do not reorder.**

| # | Task | Priority | Status | Evidence |
|---|---|---|---|---|
| 11 | Decide whether `require_v3=false` is still a supported deployment mode | P1 | **Decided — ADR 0037.** `require_v3` now defaults to `true`; `require_v3=false` remains fully supported as an explicit opt-out (`config.toml` or `ZERO_REQUIRE_V3=0`), not retired. Does **not** retire the classical data plane — see task 13's updated blockers below | `src/config.rs:91,122` — `require_v3` now defaults to `true`; env override `ZERO_REQUIRE_V3` at `src/config.rs:186-191` unchanged; `document/decisions/0037-flip-require-v3-default.md` |
| 12 | Re-home `sphinx::compute_reply_mac` / `derive_relay_reply_key` — `hs_relay.rs` depends on them independently of Sphinx | P1 | **Implemented** — ADR 0036 approved and implemented: both functions relocated verbatim to `src/hs_crypto.rs`, all 6 call sites repointed (5 the ADR named + `sphinx.rs`'s own internal call, found during re-verification), zero behavior change proven by identical before/after test results plus a new golden-value test | `src/hs_crypto.rs` (new); `src/sphinx.rs` (functions removed, `verify_reply_mac` repointed); `src/hs_relay.rs:309,320`, `src/daemon.rs:337`, `src/node_loop.rs:3460`, `src/forwarder.rs:756,879` (call sites updated); `document/decisions/0036-hs-reply-mac-independence.md` |
| 13 | Retire the classical data-plane branches in `daemon.rs` and the `MSG_SPHINX`/`MSG_SPHINX_REPLY` dispatch in `node_loop.rs` | P2 | #11 decided, but this task is **not** authorized or started by that decision — ADR 0037 was a default-value flip only, not a retirement. Remaining blockers, now specific: (1) the CLI (`zero client`/`zero demo`/`zero sphinx`) is still hardcoded to classical and unaffected by `require_v3`, unresolved product question; (2) `node_loop.rs`'s relay-side `MSG_SPHINX` dispatch has no opt-out and must keep accepting classical cells from any client — deployed-client population is an unknown evidence gap; (3) `pq_kdf.rs` still has live callers outside the classical path that would need re-auditing first | `src/daemon.rs` Sphinx call sites; `src/node_loop.rs:3391,3528`; `document/decisions/0037-flip-require-v3-default.md` |
| 14 | Migrate hidden services off the third classical onion mechanism to V3 | P2 | Not started — unaffected by ADR 0037 | `src/hs_circuit.rs`, `src/hs_relay.rs` use `crypto::onion_encrypt`/`client_session`; never consult `require_v3` |
| 15 | Delete the `testnet-unsafe-diversity` feature (formerly the bare `ZERO_V3_TEST_ALLOW_SAME_SUBNET` env var, now compile-time gated per ADR 0035) once testnet relays are re-homed to distinct `/16`s | P2 | Blocked on infrastructure | `CLAUDE.md` § "TEMPORARY V3 TEST OVERRIDE"; `src/path_selection.rs`; `Cargo.toml`; tests in `tests/phase5_path_selection_tests.rs`; `document/decisions/0035-diversity-policy-and-network-maturity.md` |
| 21 | Implement ADR 0010 §3's DirAuth-side AS/geoip lookup mechanism so `network_attribution` is populated with real data | **P0 — highest-priority follow-up to ADR 0035** | Not started | `src/dirauth/dev_pg5_process.rs:4438`, `src/dirauth/vote.rs:215` hardcode `network_attribution: vec![]`; this is what would make ADR 0013 Rules 4/5 (AS, hosting-provider isolation) real instead of structurally vacuous — see [SECURITY.md](./SECURITY.md) risk 9 |
| 22 | Fix the guard-set-persistence override-leak: `guard::load_set()` performed zero diversity re-validation, so a set built under `testnet-unsafe-diversity` could be silently reused by a later non-feature build | P1 | **Implemented, in this PR** | `guard::load_set()` now re-runs `DiversityValidator::check_diversity` pairwise across the loaded set (new `guard_set_passes_diversity`) and returns `None` on any violation, so every existing `load_set().or_else(rebuild)` caller (`directory::select_path`, `guard::load_or_construct_set`) rebuilds automatically; ADR 0035 §5; test `guard::tests::load_set_discards_and_rebuilds_a_persisted_same_subnet_set` |
| 23 | **Workstream A — diversity ADR + compile-time feature gate + deduplicated `same_subnet`.** Shipped in branch `security/diversity-and-hs-sphinx-dependency` | P1 | **Implemented, in this PR** | `document/decisions/0035-diversity-policy-and-network-maturity.md`; `src/net_prefix.rs` (new); `Cargo.toml` `testnet-unsafe-diversity` feature; `src/path_selection.rs`, `src/directory.rs`, `src/guard.rs` delegation; tests in `tests/phase5_path_selection_tests.rs` and `src/guard.rs` |

## Phase 4 — Documentation and tooling hygiene (P2)

| # | Task | Priority | Status | Evidence |
|---|---|---|---|---|
| 16 | Fix `CLAUDE.md`'s stale source-of-truth paths — it cites `docs/architecture/`, `docs/decisions/`, `docs/migration/INVENTORY.md`, none of which exist | P2 | Not started | `CLAUDE.md:10-13`; verified: all three MISSING, real files under `document/` |
| 17 | Clarify the status of `version2/` (~120 files, separate `ADR-00N` series) versus the live `document/decisions/` series | P2 | Not started | `version2/adr/ADR-005-sphinx-packet-construction.md` indicates a V2-era programme; relationship to current ADRs 0001–0034 undocumented |
| 18 | Replace or remove the no-op `package.json` lint/build scripts | P2 | Not started | `package.json` — `"lint"` and `"build"` are `console.log` stubs that always succeed |
| 19 | Add MSRV and pin the toolchain | P2 | Not started | No `rust-version` in `Cargo.toml`; no `rust-toolchain*` file |
| 20 | Confirm the `CLAUDE.md` acceptance test exists — ">99% of payload bytes differ between two consecutive links" | P2 | UNKNOWN | `CLAUDE.md` § "Test that proves the protocol works"; no test of that description identified by name during derivation |
| 24 | Build an executable node installer package (`npx`-style: `enroll` → reviewer approval → `activate`), in front of the existing `relay-admission`/`submit-descriptor` flow. Prerequisites: a published signed release, an ungated relay-side submit client, new `enroll`/`request`/`issue` subcommands, network-profile bootstrap, token expiry/single-use/binding fields | P2 — new capability | **Proposed** — ADR 0041 revised (web portal dropped); no implementation authorized | `document/decisions/0041-node-installer-package.md` |

---

## Blocked

| # | Task | Blocked by | Nature of block |
|---|---|---|---|
| 2 | Land the dependency fix on `main` | Human decision | Commit `6b715ef` sits on `claude/zero-protocol-v3-audit-8kxac9`; merging to `main` is a maintainer action |
| 13 | Retire classical data-plane branches | Task 11 only (task 12 is done) | Deleting `sphinx.rs` still breaks the classical data plane's own users regardless of #12, but no longer additionally breaks `hs_relay.rs` |
| 14 | Migrate HS to V3 | Architecture decision | No V3-native HS design exists in `spec/` or the ADRs — needs an ADR first (`CLAUDE.md` rule 2) |
| 15 | Delete the `testnet-unsafe-diversity` feature | Infrastructure | Requires relays re-homed to genuinely distinct IPv4 `/16` networks; `CLAUDE.md` names Mix1/Mix2/Exit as all in `204.168.0.0/16` |
| 21 | Implement ADR 0010 §3 population mechanism | Product/ops decision | Requires choosing and standing up a real AS/geoip dataset per DirAuth operator (ADR 0010 §3) — an operational commitment, not just code |
| 6 | Wire or retire ZDIL | Product decision | Eight ADRs (0019–0026) describe a subsystem the runtime does not use; only a human can say whether it is dormant-by-design or abandoned |
| 20 | Confirm the acceptance test | Verification pass | Requires reading all 128 `tests/*.rs` files; not completed during derivation |
| 24 | Node installer package | Product decision + release | ADR 0041's open questions (binary-first vs npm-first, side-channel vs pending queue, target network, platforms) and a first published signed release; the npm launcher is built (`packaging/npm`) but the `@zero-protocol` npm org and publishing are open |
