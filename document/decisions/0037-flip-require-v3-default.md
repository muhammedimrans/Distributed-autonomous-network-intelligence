# 0037 — Flip `require_v3`'s Config Default from `false` to `true`

**Date:** 2026-09-24
**Status:** Accepted
**Affects:** `src/config.rs:93` (`require_v3`'s `#[serde(default = ...)]` attribute, now
`default_true` — was `default_false`), `src/config.rs:125` (`ZeroConfig::default()`'s
struct literal, now `require_v3: true` — was `false`);
`tests/c3_5_6_7_v3_eligibility_tests.rs` (`item7_require_v3_defaults_to_true`, renamed
and inverted from `item7_require_v3_defaults_to_false`; `item7b_...` inverted to expect
`true` on a missing-field config; new `item7c_explicit_require_v3_false_in_config_toml_still_loads_as_false`
regression test); `tests/guard_pinning_v3_capability_test.rs` (client daemon spawn now
sets `ZERO_REQUIRE_V3=0` explicitly, since it can no longer rely on the env var's mere
absence to reach the classical path); `info/TASKS.md` task 11 (marked decided) and task
13 (blockers re-specified); `info/MEMORY.md` (`§3.1`, `§3.4`, gotchas, next-tasks,
open-questions sections); `info/DECISIONS.md` (ADR-B02 corrected, ADR-P01 marked decided).
**Does not affect:** `src/node_loop.rs`'s relay-side `MSG_SPHINX`/`MSG_CELL` dispatch
(zero code reads of `require_v3` there — confirmed by grep, only one comment
occurrence); `src/client.rs` or any of the three CLI subcommands it backs (`zero
client`/`zero demo`/`zero sphinx` — `main.rs` has zero references to `require_v3` at
all); `src/sphinx.rs`, `src/pq_kdf.rs`, `src/reply.rs`, `src/mix_local.rs` (not modified,
not deleted, still fully load-bearing for the classical path); `src/hs_relay.rs`,
`src/hs_circuit.rs`, `src/hs_crypto.rs` (ADR 0036's relocation — confirmed zero
interaction with `require_v3`, by grep, before this ADR's implementation); anything
under `src/dirauth/*`.
**Spec sections:** none — this is a config default-value change, not a wire, protocol,
or cryptographic change. `require_v3=true`'s behavior (which was already spec-conformant
and already shipped, ADR 0013/C3-5/C3-6/C3-7) is unchanged; only which value a
default-configured client picks up is different.

---

## Problem

`ADR-P01` in `info/DECISIONS.md` (Part B, "Open decisions") asked whether
`require_v3=false` was still a supported deployment mode, and flagged it as blocking
[TASKS.md](../../info/TASKS.md) Phase 3 (legacy retirement) in its entirety. Re-derived
fresh for this ADR, not inherited from that prior framing:

- `require_v3` is a plain `bool` field on `ZeroConfig` (`src/config.rs`), defaulting to
  `false` via both an explicit `impl Default for ZeroConfig` struct literal and a
  `#[serde(default = "default_false")]` attribute (two independent defaulting paths that
  must agree: the struct literal governs `ZeroConfig::default()` when no config file
  exists or fails to parse; the serde attribute governs what an old config.toml missing
  the `require_v3` key deserializes to).
- The only code that ever reads this field is `src/daemon.rs` — roughly fifteen `if
  require_v3 { <V3-only builder/dispatch> } else { <original classical code,
  unchanged> }` sites (path selection for circuit[0] and multipath circuits, TUN
  packet-splitter routing, SOCKS5 V3 bridge construction, health-monitor rebuild
  dispatch, in-place rekey rotation gating) plus `src/config.rs`'s own load/env-override
  logic. Every other file that mentions `require_v3` (`guard.rs`, `socks5.rs`,
  `directory.rs`, `node_loop.rs`, `payments_bprime/concurrency.rs`, `deep_tests.rs`) does
  so only in comments or doc text — zero executable reads outside `daemon.rs`.
- `require_v3=true`'s behavior was already production-quality and already the
  spec-conformant, no-downgrade path (C3-5/C3-6/C3-7, `docs/migration/C3-5_6_7_V3_ELIGIBILITY_AND_NO_DOWNGRADE_COMPLETION_REPORT.md`).
  The only thing `false` and being the default achieved was compatibility inertia — no
  architectural requirement anywhere in `spec/`, the architecture doc, or any prior ADR
  requires `require_v3` to default to `false`. It was a migration-era compatibility
  default, not a frozen behavior — this is the finding that makes the flip safe rather
  than merely convenient.

## What this ADR is not

This ADR does **not** retire the classical data plane. It is scoped to exactly one
struct field's default value. In particular, it does **not**:

- Delete, gate, or modify `src/sphinx.rs`, `src/pq_kdf.rs`, `src/reply.rs`, or
  `src/mix_local.rs`. All four remain fully compiled and fully reachable, exactly as
  before.
- Modify `src/node_loop.rs`'s relay-side dispatch. A relay running this build continues
  to accept `MSG_SPHINX`/`MSG_SPHINX_REPLY` classical cells from any client that sends
  them, unconditionally — this is deliberate, since deployed-client population (how many
  real clients out there still run pre-ADR-0037 builds, or explicitly set
  `require_v3=false`) is an unresolved evidence gap this ADR does not attempt to close.
- Modify `src/client.rs` or any of the CLI subcommands it backs (`zero client`, `zero
  demo`, `zero sphinx`). These never read `ZeroConfig` at all (confirmed: `src/main.rs`
  has zero `require_v3` references), so they are structurally unaffected regardless of
  this ADR — not because of any change made here.
- Add a deprecation warning, migration notice, or any new runtime behavior. The flipped
  default is the entire change; the loud `[security] ERROR: ...` print CLAUDE.md
  requires already exists for the unrelated `testnet-unsafe-diversity` override and is
  untouched. `require_v3=true`'s own fail-closed behavior (hard error on an unsatisfiable
  V3-only path) was already shipped and is unchanged by this ADR.

## Decision

Flip `require_v3`'s default from `false` to `true`, in both defaulting paths
(`ZeroConfig::default()`'s struct literal and the `#[serde(default = ...)]` attribute),
so both agree post-change exactly as they agreed pre-change. `require_v3=false` remains
fully supported, not deprecated: an operator sets it explicitly via `config.toml`
(`require_v3 = false`) or `ZERO_REQUIRE_V3=0`, and every `daemon.rs` `else` branch that
implements the classical path is still there, unedited, and still reachable.

## Why this is safe (the migration-archaeology finding)

No code path found during this ADR's Phase 0 verification assumes the default is
`false` in a way that breaks under the flip, beyond the intended effect itself
("existing deployments that don't set the env var explicitly will now get V3 behavior"
— which is the point of the change, not a defect). Specifically checked and ruled out:

- **A config-migration path reading an absent value as `false` through a different
  mechanism than the struct default** — none exists. There is exactly one load path
  (`ZeroConfig::load()`), and it falls back to `ZeroConfig::default()` on any missing or
  unparseable file, which now agrees with the serde default.
- **A downstream consumer hardcoding an expectation of `false`** — two tests did
  exactly this and needed updating as part of this same change (not a coverage loss —
  see "Test impact" below): `item7_require_v3_defaults_to_false` and
  `item7b_pre_c3_5_config_toml_without_require_v3_still_loads`, both in
  `tests/c3_5_6_7_v3_eligibility_tests.rs`, asserted `!cfg.require_v3`. Both directly
  test the value being flipped, so inverting them is the correct fix, not a workaround.
- **ADR 0036's `hs_crypto.rs` relocation interacting with `require_v3`** — confirmed
  zero interaction, by grep across `hs_crypto.rs`, `hs_relay.rs`, `hs_circuit.rs`
  (zero matches). Hidden services never read this flag before or after ADR 0036, and
  this ADR does not change that.

## Test impact

Ran `cargo test --all-features --no-fail-fast` (not the default fail-fast mode, which
would have silently skipped every integration-test file ordered after the first
failure) on both unmodified `main` (baseline) and this change, and diffed the two
full failed-test lists byte-for-byte. **Zero new failures.** The diff showed exactly one
line of difference, and it went the other way: `write_then_read_self_descriptor_round_trips_the_real_key`
failed on the baseline run and did not fail on this change's run — a flaky,
unrelated real-I/O test (this ADR does not touch descriptor read/write), not something
this change fixed or broke.

Two categories of impact, both handled in this same PR rather than left as silent
coverage loss:

1. **Tests whose entire subject was the default value itself** —
   `item7_require_v3_defaults_to_false`/`item7b_...` (above). Renamed/inverted to assert
   `true`, since testing the old default after flipping it would be testing something
   now false, not preserving coverage. Added a third test,
   `item7c_explicit_require_v3_false_in_config_toml_still_loads_as_false`, that didn't
   exist before — a direct regression check that an explicit `require_v3 = false` in
   `config.toml` still round-trips correctly, which is the affirmative claim this ADR
   makes about the classical path remaining a real, supported opt-out.
2. **A test implicitly covering the classical path via the old default** —
   `tests/guard_pinning_v3_capability_test.rs::test_guard_pinning_alone_builds_v3_circuit_without_require_v3_workaround`
   spawns a real client daemon with a fresh `HOME` and previously set no `config.toml`
   and no `ZERO_REQUIRE_V3` env var at all, relying on the implicit default to stay
   `false` so it exercised a distinct code path from
   `pg5_v3_node_environment_test.rs`'s explicit `ZERO_REQUIRE_V3=1` test. Left
   unmodified, this test would have silently started exercising `require_v3=true`
   instead after the flip — collapsing into a near-duplicate of the other test and
   quietly losing its stated classical-path coverage. Fixed in this PR: the client
   daemon spawn now sets `ZERO_REQUIRE_V3=0` explicitly.

This test's real-multi-process bring-up (real PG-5 authority chain, real installed
relay identities, real Guard/Mix1/Mix2/Exit processes) fails in this sandboxed CI
environment both before and after the fix, byte-identically (`mix1 did not register` /
timeout-class failure) — confirmed by running it against both the baseline and the
modified tree. This is the same class of environment-dependent flakiness affecting
other real-multi-process tests in this suite (e.g. `adr0028_extend_fail_closed_suite`),
unrelated to this ADR's change, and not something this ADR's scope covers fixing.

**Full verification output** (all-features, no-default-features, release build) is
recorded in the PR this ADR ships with, not reproduced here.

## Compatibility

An operator who has never written `~/.zero_protocol/config.toml`, or whose config.toml
predates the `require_v3` field, now gets `require_v3=true` by default — V3-only path
selection, hard failure on an unsatisfiable V3 path, no legacy/TLS/Sphinx circuit ever
built silently in its place. An operator who wants the previous behavior sets
`require_v3 = false` in `config.toml` or `ZERO_REQUIRE_V3=0`; both remain fully
supported, tested code paths, not deprecated shims.

## Rejected alternatives

None formally evaluated beyond the two named in ADR-P01's original framing: (b) keep
`false` and formally accept the dual-path state by amending `CLAUDE.md` rule 5, and (c)
keep `false` until an unspecified deprecation window elapses. Both were rejected on the
same basis: no architectural requirement was found anywhere that `require_v3` must
default to `false`, so there was no reason to keep accepting the weaker default once
that was confirmed, and no deprecation window is needed for a change that keeps the
alternative fully supported rather than removing it.

## Related ADRs

ADR-P01 (`info/DECISIONS.md`, Part B) is the open-decision record this ADR resolves —
marked decided there, pointing back to this file. Does not modify or depend on ADR 0035
or ADR 0036; both are orthogonal (diversity policy and the HS reply-MAC relocation,
respectively) and neither reads or is read by `require_v3`.
