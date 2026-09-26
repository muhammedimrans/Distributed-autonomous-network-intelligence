# 0035 — Diversity Policy and Network Maturity

**Date:** 2026-09-20
**Status:** Accepted — implemented; the compile-time `testnet-unsafe-diversity` feature and the four `ZERO_V3_TEST_*` overrides ship in `src/path_selection.rs::DiversityTestOverride` (see the CLAUDE.md TEMPORARY V3 TEST OVERRIDE section)
**Affects:** `src/path_selection.rs` (`DiversityValidator::same_subnet_test_override_enabled`, `DiversityValidator::same_subnet`); `src/directory.rs` (`same_subnet`); `src/guard.rs` (`load_set`, new `guard_set_passes_diversity`); new module `src/net_prefix.rs`; new Cargo feature `testnet-unsafe-diversity`; `CLAUDE.md` ("TEMPORARY V3 TEST OVERRIDE" section); `zero_features/14-guard-selection-and-path-diversity.md`
**Spec sections:** none changed — no wire field, no new signed artifact, no new canonicalization. Rule 3 (IPv4 `/16`/IPv6 `/32` network-prefix isolation, ADR 0013 §2) is unchanged in value and unconditional applicability; only its test-only escape hatch changes shape (env var → compile-time feature).
**Does not affect:** `dirauth/`, `spec/wire.md`, `spec/handshake.md`, `crypto.rs`'s classical family, `handshake_engine.rs`, `onion_fwd.rs`/`onion_bwd.rs` — none of these are touched by this ADR (per this session's explicit scope boundary). Rules 1, 2, and the Guard-Exit country/AS isolation check (`check_guard_exit_isolation`) — unchanged, unaffected. The persisted `GuardSet`'s own diversity check (`guard::construct_set`/`refill_warm_slot`, via `directory::violates_diversity`) — unchanged in behavior; this ADR records why it was never, and should not be, wired to the same override.

---

## Problem

Two problems, found by direct source audit (V3 Subnet Diversity Rule audit, this session, verified at commit `5c27d420629b03a221a309e7764f9493c8578741`), not by design intent:

**1. The test-only same-subnet bypass is a runtime setting, not a compile-time one.** `ZERO_V3_TEST_ALLOW_SAME_SUBNET=1` (`path_selection.rs:176`) is read via `std::env::var` at call time inside `DiversityValidator::check_diversity`'s Rule 3 branch. Any process — including a production-built binary — that happens to run with this environment variable set silently bypasses subnet isolation, with only an `eprintln!` warning as a record. There is no way to prove a given binary *cannot* be induced into bypassing Rule 3 short of controlling its environment at every invocation.

**2. Rules 4 and 5 (Autonomous System isolation, hosting-provider isolation) are structurally vacuous in the current codebase — this is the primary finding of this ADR, not a secondary note.** `DiversityValidator::check_diversity`'s Rule 4/5 branch (`path_selection.rs:246-267`) only evaluates when both candidates carry `Some(network_attribution)`; per ADR 0010 §5 ("absent = unknown, never matches"), a missing attribution can never trigger a rejection. The actual vote-construction code that would populate `network_attribution` — `src/dirauth/dev_pg5_process.rs:4438` — hardcodes `network_attribution: vec![]`. `src/dirauth/vote.rs:215` (an empty/default vote path) does the same. **No code anywhere in this repository implements the DirAuth-side AS/geoip lookup mechanism ADR 0010 §3 specifies** ("each DirAuth maintains its own local, periodically-refreshed snapshot dataset"). The schema (`RelayNetworkInfo`, `vote.rs:38`) was frozen by ADR 0010; the populating mechanism was never built. Consequence: **Rule 3 (subnet) is the sole diversity check that structurally enforces anything today** — Rules 4 and 5 exist in code, are exercised by tests against synthetic `network_attribution` data, but pass vacuously against every real vote this codebase's own tooling can produce.

A third, related finding, surfaced during this ADR's drafting: **the test override's effect could persist past its own scope via disk state.** `path_selection::GuardManager::get_or_create_guard_set` (used only as an inline fallback inside `directory::select_path` when `guard::load_set()` returns `None`) evaluates diversity through the same override-sensitive `DiversityValidator::check_diversity` call as ordinary path selection, then unconditionally calls `guard::save_set()` on whatever set it builds. `guard::load_set()` (`guard.rs:245-249`, pre-fix) performed pure deserialization with zero diversity re-validation. A guard set built while the override was active could therefore be persisted to `~/.zero/guard_set.json` and silently reused by a later run of a binary that was **not** built with the override compiled in at all. **This is fixed, in this same change** — see "Decision §5" below; it is no longer an open item.

## Why a runtime env var is the wrong shape for this override

| Option | Verdict |
|---|---|
| **Keep the env var as-is** | Rejected. Nothing distinguishes a test binary from a production one at the binary level; the only enforcement is operator discipline plus a printed warning, which CLAUDE.md's own "never downgrade silently" principle treats as necessary-but-insufficient when a stronger mechanism (compile-time exclusion) is available and cheap. |
| **Remove the override entirely, require real infrastructure for all testing** | Rejected as out of scope for this ADR — the override exists because the current Hetzner integration testnet's Mix1/Mix2/Exit share `204.168.0.0/16` (`CLAUDE.md`, "TEMPORARY V3 TEST OVERRIDE"), and re-homing that testnet's relays is an infrastructure change this ADR cannot make. Removing the override without re-homing the testnet would make V3 4-hop testing impossible on current infrastructure, contradicting this ADR's instruction to retain, not weaken, the property while unblocking testing. |
| **Compile-time Cargo feature, off by default (chosen)** | A binary built without `testnet-unsafe-diversity` cannot bypass Rule 3 under any environment configuration — the code path doesn't exist in that binary. This is strictly stronger than the env-var gate while preserving the exact same escape hatch for testnet use, and matches this repository's own established pattern for marking test-only surfaces (`dev-fixtures`, `payments_bprime`, `authority-live` — all `Cargo.toml` features, none in `default`). |

## Decision

### 1. Rule 3 (subnet isolation) is retained, unconditionally, in every profile — no relaxation

IPv4 `/16` and IPv6 `/32` isolation (ADR 0013 §2 Rule 3) applies to **every** hop pair in **every** privacy profile (L1/L2/L3), including Guard-Exit pairs specifically. This ADR introduces **no** mechanism, flag, or code path that relaxes Rule 3 for any subset of hop roles or profiles beyond the existing, unchanged testnet override. **Middle-hop prefix relaxation is explicitly considered and explicitly not enabled by this ADR** — see "Open items."

### 2. The invariant this ADR is built on

**No relay attribute, capability flag, or trust level may ever widen the diversity candidate pool. Only admission policy (fingerprint, revocation, online status, V3-capability, and the diversity rules themselves) may narrow it.** This ADR's compile-time feature gate is consistent with this invariant only because it narrows the set of *builds* that can bypass Rule 3 (to builds that explicitly opted in at compile time) — it does not, in any build, allow a relay's own advertised properties to exempt itself from the check.

### 3. Rules 4/5 vacuity is recorded, not silently fixed

This ADR does not implement the ADR 0010 §3 population mechanism — that is out of scope here (flagged in `info/TASKS.md` as the highest-priority follow-up, since it is what would make Rules 4/5 real rather than documentation of an aspiration). This ADR's obligation is narrower: state plainly, in the normative decision record, that Rules 4/5 do not enforce anything today, so that Rule 3 is understood as the network's actual, sole, structurally-enforcing diversity property until that follow-up lands.

### 4. Three subnet-comparison call chains exist; exactly two become feature-gated, one stays override-immune by design

Traced by direct call-graph reading (this session, both the original audit and this ADR's drafting):

| # | Chain | Reached from | Override-sensitive after this ADR? |
|---|---|---|---|
| 1 | `PathSelector::select_path` → `DiversityValidator::check_diversity` → `DiversityValidator::same_subnet` | Both `directory::select_path` (classical/`require_v3=false`) and `directory::select_path_require_v3` — same shared engine, ADR 0013's own doc comment: "Identical diversity/weighting engine as `select_path`" | **Yes** — gated by `testnet-unsafe-diversity` |
| 2 | `GuardManager::get_or_create_guard_set` → `DiversityValidator::check_diversity` → same `same_subnet` | Inline fallback inside `directory::select_path`, only when `guard::load_set()` returns `None` | **Yes** — inherits the gate automatically (same `check_diversity` call); its disk-persistence gap is closed in Decision §5 below |
| 3 | `guard::construct_set`/`refill_warm_slot` → `directory::diversity_narrow` → `directory::violates_diversity` → `directory::same_subnet` | The persisted `GuardSet`'s own construction/refill path | **No — unchanged, no env/feature read added** |

Chain #3's override-immunity is **resolved here as intentional**, not an oversight to fix: the persisted guard set is long-lived (60-day default lifetime, ADR 0013 §4.3) client state that a testnet operator building with `testnet-unsafe-diversity` would still want protected from same-subnet contamination on the specific mechanism meant to be the durable, careful one — the override exists to unblock *ad-hoc per-circuit path selection* against a known, temporary, same-subnet testnet topology, not to relax the guard set a client commits to for weeks. Chains #1 and #2 both flow through per-circuit or fallback-bootstrap selection where the testing need actually exists; chain #3 does not share that need and was never granted the escape hatch, which this ADR preserves rather than "fixes" in either direction.

## Compatibility

No wire, consensus, or cryptographic change. `testnet-unsafe-diversity` is not in `default` (`Cargo.toml`), so every existing build target (`cargo build`, `cargo build --release`, `cargo test`, CI's `cargo check --lib`/`--bin zero` with and without `dev-fixtures`) is unaffected unless the feature is explicitly requested.

### 5. Chain #2's disk-persistence gap — fixed, not left open

`guard::load_set()` (`guard.rs`) now re-runs `DiversityValidator::check_diversity` pairwise across every member of a loaded `GuardSet` before returning it (new private helper `guard_set_passes_diversity`, each member checked against every member before it — the same incremental "candidate vs. already-chosen" shape `check_diversity` is called with everywhere else in this codebase, e.g. `construct_set`/`get_or_create_guard_set`). If any pair fails diversity (Rule 3 in practice — the concrete threat this closes is a set built while `testnet-unsafe-diversity`'s Rule 3 override was active surviving on disk into a run of a binary that doesn't even have that override compiled in; Rules 1/2 have no override so a validly-constructed set can't fail them, and Rules 4/5 are vacuous per this ADR's primary finding so they cannot fail either), `load_set()` logs `[security] ERROR: ...` (no addresses — CLAUDE.md's logging rules apply here like anywhere else) and returns `None` instead of the stale set.

This deliberately does **not** call `get_or_create_guard_set` from inside `load_set()` itself — doing so would recurse (`get_or_create_guard_set` itself calls `load_set()` first). Instead, `load_set()` returning `None` is exactly the signal every existing caller already treats as "no set persisted, build one": `directory::select_path`'s `guard::load_set().or_else(|| ... get_or_create_guard_set(...))` (chain #2's own entry point) and `guard::load_or_construct_set`'s reconstruction fallback both rebuild a fresh, diversity-valid set automatically, with no change needed to either. `guard::probe_and_rotate` (the independent 10-minute rotation task) treats a `None` from `load_set()` as "nothing to rotate this cycle" (unchanged, pre-existing behavior) — the next `load_or_construct_set`/`get_or_create_guard_set` call rebuilds.

Tested by `guard::tests::load_set_discards_and_rebuilds_a_persisted_same_subnet_set`: persists a hand-built two-member set sharing IPv4 `/16` `204.168.0.0/16` directly via `save_set()` (bypassing `construct_set()`/`get_or_create_guard_set()`, neither of which would ever produce such a set), confirms `load_set()` returns `None` for it, then confirms `load_or_construct_set` rebuilds and persists a genuinely fresh, diverse set rather than resurrecting the discarded one.

## Open items (not resolved by this ADR)

1. **Rules 4/5 population mechanism** (ADR 0010 §3) — unimplemented; tracked as a follow-up, not this ADR's scope.
2. **`/16`/`/32` threshold rationale** — per the V3 Subnet Diversity audit §10, no repository document establishes why `/16` specifically (not `/20`, `/24`) was chosen for IPv4, or why `/32` for IPv6, beyond the general cheap-VPS-Sybil-clustering rationale in ADR 0013's Context and architecture §0.3 D-02. **The specific numeric thresholds are recorded here as post-hoc reconstruction of engineering judgment, not as a measured or externally-validated boundary.** No false precision is claimed. UNKNOWN — needs human input if a measurement or external-research basis exists outside this repository.
3. **Middle-hop prefix relaxation** — explicitly not enabled by this ADR. If a future measurement study (open item 2) established that middle-hop (non-Guard/Exit) prefix collisions carry materially lower risk than Guard-Exit collisions, a future ADR could propose relaxing Rule 3 for middle hops specifically. This ADR takes no position on whether that would be sound — it only records that no such relaxation exists today and none is introduced here.

## Related ADRs

ADR 0013 (Phase 5 Path Selection, Diversity Enforcement, and Guard Management — defines Rule 3 and the 5-point diversity model this ADR narrows the escape hatch for). ADR 0010 (Network Attribution — defines the `network_attribution` schema Rules 4/5 depend on, and whose §3 population mechanism remains unimplemented, per this ADR's primary finding).


---

## Update — 2026-09-26: per-rule node-placement switches

Appended (ADRs are append-only); the decision above is unchanged in kind.

The Hetzner testnet's Mix1, Mix2 and Exit share one hosting provider and
AS as well as one /16. Once consensus `network_attribution` is populated
(ADR 0010, progress item P2-8), Rules 4–5 and the guard/exit country rule
would block that testnet exactly as Rule 3 does today. The single Rule 3
switch is therefore generalised into `path_selection::DiversityTestOverride`:

| Variable (`1` relax, `0`/unset enforce) | Rule |
|---|---|
| `ZERO_V3_TEST_ALLOW_SAME_SUBNET` | Rule 3 — /16 or /32 |
| `ZERO_V3_TEST_ALLOW_SAME_AS` | Rule 4 — AS |
| `ZERO_V3_TEST_ALLOW_SAME_PROVIDER` | Rule 5 — hosting provider |
| `ZERO_V3_TEST_ALLOW_SAME_COUNTRY` | guard/exit country |
| `ZERO_V3_TEST_RELAX_NODE_RULES` | all four (a per-rule `0` still wins) |

Unchanged safety properties: compiled in only with `testnet-unsafe-diversity`
(otherwise `enabled()` is `const false` and nothing is read); fingerprint and
family rules are never relaxable; every bypass logs a `[security] ERROR`
line; persisted guard-set construction ignores all switches. Tests:
`tests/phase5_path_selection_tests.rs` (`node_rule_switches` module under the
feature, plus an always-on test that the switches are inert without it).
