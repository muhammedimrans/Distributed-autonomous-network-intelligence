# Critical Handshake Downgrade Remediation Report

**Scope: Critical 1 only** (handshake downgrade). Critical 2 (privacy log leakage) and
Critical 3 (V3 runtime selection) were **not** touched. R0's known, unrelated build
blockers were **not** fixed. No commit, no push. Built on
`docs/migration/V3_COMPLETE_INDEPENDENT_VALIDATION_AUDIT.md`,
`docs/migration/SECURITY_RUNTIME_REMEDIATION_PLAN.md`,
`docs/migration/R0_BUILD_RESTORATION_CHECKPOINT.md`, and
`docs/migration/R0_REMEDIATION_LEDGER.md`.

---

## Scope note: five call sites fixed, not two

The task's CURRENT EVIDENCE section names "two call sites" — the server-side
`send_fallback_0x30!` invocations in `node_loop.rs`. Those two are fixed (§3, §4 below).

Tracing the complete dispatch/fallback path per the task's own instruction ("Audit the
complete handshake-dispatch and fallback paths... Confirm exactly where... authenticated
0x31 can fall back to 0x30") surfaced **three additional, symmetric call sites on the
client side** (`daemon.rs`) exhibiting the identical defect class: a client that explicitly
sent an authenticated `0x31` request would accept a weaker `0x30` response (with only a
`WARN:` log line, no rejection) or a classical `0x01` response (with **no warning at all**)
and complete the handshake anyway. This directly matches the OBJECTIVE ("prevent weaker
handshake types from being accepted when the connection is required to use authenticated
V3/PQ handshake semantics") and is exactly what test requirements 7 and 8 test for. Leaving
these three sites unfixed would have left the objective factually unmet. All five sites use
the same fix pattern (hard reject, no fallback), matching the "existing code already
contains a hard-discard pattern for another authentication failure" precedent the task
itself points to.

---

## 1. Exact vulnerability

Two independent, symmetric failure modes, both already live and network-reachable:

- **Server-side (relay)**: on receiving a `0x31` (`MSG_HANDSHAKE_PQ_AUTH`) request, if the
  relay's own certificate is missing or expired, it silently built and sent a full,
  successful `0x30`-shaped unauthenticated session instead of rejecting the connection.
- **Client-side**: on sending a `0x31` request, if the response received was a `0x30`-typed
  response, the client logged a warning and completed the handshake anyway; if the response
  was a classical `0x01`-typed response, it completed the handshake with **no warning at
  all**.

In both directions, an explicitly-requested authenticated handshake could silently end as
an unauthenticated one.

## 2. Root cause

- Server side: the `0x31` handler's certificate-problem branches
  (`node_loop.rs`, `own_node_id == None` and `now_ts > expiry_ts`) invoked a
  `send_fallback_0x30!` macro that treats the relay's own local certificate state as a
  peer-facing business-as-usual event, rather than a hard failure.
- Client side: the response-dispatch `if`/`else if`/`else` chain (three near-identical
  copies across `daemon.rs`'s `build_one_circuit` and `build_one_circuit_tls`) accepted
  *any* handshake-shaped response type the receive loop let through, and only gated the
  strict authenticated branch on matching `MSG_HANDSHAKE_PQ_AUTH` + correct length +
  `use_auth` — with no corresponding hard-reject for the case where `use_auth` was true but
  the match failed. It fell through to the weaker branches instead of failing.
- In neither direction did the pre-existing code apply the same fail-closed discipline
  already used two branches away for the `expected_node_id` mismatch check
  (`node_loop.rs`) — direct evidence the pattern was known and applied inconsistently, not
  unknown.

## 3. Files changed

| File | What changed |
|---|---|
| `src/node_loop.rs` | Both `send_fallback_0x30!(...)` invocations replaced with hard discard (log + `continue`, no response sent). The macro definition itself is left in place, now unreferenced (see §11). |
| `src/daemon.rs` | Three new guard blocks added, one immediately before each of the three response-dispatch `if`/`else if`/`else` chains (in `build_one_circuit`, and `build_one_circuit_tls`'s TLS-guard-hop block and its subsequent-UDP-hops block). Each: `if use_auth && (buf[0] != MSG_HANDSHAKE_PQ_AUTH || len != HS_AUTH_RESP_LEN) { return Err(...) }`. No other logic in either file was touched. |
| `tests/sec_downgrade_01_handshake_tests.rs` | New file — 13 tests, see §6. |

No other file was modified in the course of this task. `git diff --stat -- src/daemon.rs
src/node_loop.rs` shows exactly 38 and 22 lines changed respectively, entirely additive
(guard blocks / discard bodies), no deletions of unrelated code, no reformatting.

## 4. Exact behavior before

- **Server**: `0x31` request + relay has no certificate loaded → relay builds a real,
  working (but unauthenticated) `0x30`-shaped session, sends it, inserts it into `pending`,
  logs `"0x31 → 0x30 fallback (no cert) for <peer>"`. Same for an expired certificate
  (`"0x31 → 0x30 fallback (cert expired) for <peer>"`). Both are **success** paths from the
  relay's perspective — a session is created and usable.
- **Client** (`use_auth == true`, i.e. an authenticated attempt was explicitly made):
  - Response is `0x30`-typed → `eprintln!("WARN: expected 0x31 ... got 0x30 — downgrade")`,
    then the classical-PQ (`0x30`) response is parsed and accepted; `rep.record_handshake_ok`
    is called; the hop is added to the circuit as a successful, unauthenticated session.
  - Response is `0x01`-typed → falls to the final `else` (classical) branch silently, no
    warning printed at all, same successful-unauthenticated outcome.

## 5. Exact behavior after

- **Server**: both certificate-problem branches log a distinct, precise message
  (`"0x31 no certificate loaded — discard (no fallback) from <peer>"` /
  `"0x31 certificate expired — discard (no fallback) from <peer>"`) and `continue` —
  identical control flow to the pre-existing `expected_node_id`-mismatch branch immediately
  above them: no response is sent, no session is created, no state is inserted into
  `pending`. Per CLAUDE.md invariant #7, no observable response is produced.
- **Client** (`use_auth == true`): any response that is not *exactly* a well-formed `0x31`
  response (right type **and** right length) is rejected immediately, before the
  three-way dispatch is even reached, with `return Err("0x31 handshake downgrade rejected
  at <hop> (expected authenticated response, got type <t> len <n>)")`. This propagates up
  through `build_one_circuit`/`build_one_circuit_tls`'s `?`-based error handling exactly
  like any other handshake failure (e.g. a DH-failure or timeout) already did — the circuit
  build for that hop fails closed, no partial/downgraded session is created.
- **Unchanged**: a hop whose directory descriptor genuinely lacks `ed25519_pk`
  (`use_auth == false` from the start) still sends and accepts a plain `0x30` handshake
  exactly as before — this is the permitted legacy-compatibility case (task item 5), and no
  line governing that decision (`let use_auth = !hop.ed25519_pk.is_empty();`) was touched.
  The separate, always-unauthenticated `rekey_circuit_sessions` path (which never attempts
  `0x31` at all) is also completely untouched.

## 6. Tests added/updated

New file `tests/sec_downgrade_01_handshake_tests.rs`, 13 tests. Because `daemon.rs` and
`node_loop.rs` are declared only in `src/main.rs` (bin-only, not part of `src/lib.rs` —
confirmed independently by `tests/handshake_auth_fixes.rs`'s own doc comment, *"All helpers
are inlined — binary-only crate, no lib.rs"*), their functions are not reachable from an
ordinary library-linked integration test. The suite is split accordingly:

**Real, executable tests** against `zero_protocol::crypto` (library-linked, genuinely
exercised, not structural):
- `valid_confirmation_mac_verifies` — positive control (test 1's underlying primitive).
- `tampered_confirmation_mac_is_rejected` — test 5 (bit-flipped MAC rejected).
- `confirmation_mac_is_bound_to_the_transcript` — test 5 (MAC over a substituted
  transcript rejected — transcript-binding property).
- `wrong_length_confirmation_mac_is_rejected` — malformed-input hardening.

**Structural regression assertions** against the fixed source files, following the same,
already-established methodology `tests/regression_anchors.rs` uses for its own bin-only
anchors (its own words: *"a source assertion is weaker than a packet capture and is
honestly labelled as such"*):
- `relay_no_longer_invokes_send_fallback_0x30` — tests 2, 3, 6 (zero remaining invocations).
- `relay_missing_certificate_branch_discards` — test 2.
- `relay_expired_certificate_branch_discards` — test 3.
- `malformed_on_disk_certificate_is_treated_as_absent` — test 4 (confirms
  `load_cert_for_port`'s pre-existing wrong-length→`None` behavior, which combined with the
  fixed `None` branch means a malformed on-disk cert now hard-rejects too).
- `client_rejects_weaker_response_to_authenticated_attempt_at_all_call_sites` — tests 7, 8
  (asserts the guard is present at exactly 3 sites and rejects on wrong type, which
  excludes both `0x30` and `0x01`).
- `valid_authenticated_response_dispatch_is_unchanged` — test 1 (the original
  well-formed-response success path is untouched).
- `legitimate_non_auth_opt_in_decision_is_unchanged` — test 9.
- `rekey_path_is_untouched_and_out_of_scope` — test 9 (continued).
- `eds_002_t03_anchor_limitation_is_documented` — see §7.

**All 13 tests pass.** Executed by compiling directly with `rustc` against the already-built
`zero_protocol` library artifact (`target/debug/deps/libzero_protocol-*.rlib`), bypassing
`cargo test`'s requirement to pre-build every `[[bin]]` target (needed for
`CARGO_BIN_EXE_*` support) — see §8 for why plain `cargo test` cannot run this file today,
and why that is unrelated to this fix's correctness:

```
running 13 tests
test confirmation_mac_is_bound_to_the_transcript ... ok
test malformed_on_disk_certificate_is_treated_as_absent ... ok
test legitimate_non_auth_opt_in_decision_is_unchanged ... ok
test client_rejects_weaker_response_to_authenticated_attempt_at_all_call_sites ... ok
test relay_expired_certificate_branch_discards ... ok
test relay_missing_certificate_branch_discards ... ok
test relay_no_longer_invokes_send_fallback_0x30 ... ok
test rekey_path_is_untouched_and_out_of_scope ... ok
test valid_confirmation_mac_verifies ... ok
test tampered_confirmation_mac_is_rejected ... ok
test valid_authenticated_response_dispatch_is_unchanged ... ok
test eds_002_t03_anchor_limitation_is_documented ... ok
test wrong_length_confirmation_mac_is_rejected ... ok

test result: ok. 13 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

Also confirmed via `cargo check --test sec_downgrade_01_handshake_tests` (the ordinary
`cargo` path, which does **not** require pre-building bin targets): `Finished 'dev' profile
[unoptimized + debuginfo] target(s)` — 0 errors.

`tests/regression_anchors.rs` (the existing file, not modified) was compiled and run the
same way, to obtain the real EDS-002-T03 result for §7 below.

## 7. EDS-002-T03 result

**Still reports the defect as present (fails), and this is expected, not a sign the
vulnerability remains.**

`anchor_eds_002_t03_no_unauthenticated_handshake_fallback`'s assertion is
`!read_src("daemon.rs").contains("use_auth")` — a blunt string-match proxy. It cannot
distinguish "`use_auth` gates entry into a silent-downgrade branch" (the actual defect it
was written against) from "`use_auth` decides which handshake type to *attempt*, with a
hard-reject guard now preventing any downgrade of an in-progress authenticated attempt"
(this fix's actual, narrower result). Since `use_auth` legitimately remains in `daemon.rs`
(task item 5 explicitly requires preserving that opt-in decision — see §5 "Unchanged"), the
anchor's literal string match still finds it and still fails, per its own inverted
pass/fail contract (*"must fail against the current implementation and must pass once
remediated"*).

Actual run output:
```
test anchor_eds_002_t03_no_unauthenticated_handshake_fallback ... FAILED
thread '...' panicked at tests/regression_anchors.rs:116:5:
ANCHOR EDS-002-T03 (INV-AUTH-01/02, ZP-C-15): daemon.rs still gates authentication on a
`use_auth` condition derived from directory contents, ...
```

This anchor was **not modified** — redefining another anchor's contract is not this task's
call, and the anchor's own documentation explicitly anticipates and accepts this kind of
imprecision. The new test `eds_002_t03_anchor_limitation_is_documented` in the added file
records the distinction directly: `use_auth` is confirmed present (expected, permitted) AND
`send_fallback_0x30!("` is confirmed absent (zero matches) — i.e., the *actual* downgrade
behavior the anchor's doc comment describes ("a malformed or suppressed authenticated
response falls through to the unauthenticated branch") is closed, even though the anchor's
own structural proxy cannot detect that specifically. **Recommendation, not performed
here**: a future, separately-scoped pass could sharpen EDS-002-T03's assertion (e.g. to
grep for `send_fallback_0x30` or the specific fallback pattern instead of the bare string
`use_auth`) — out of scope for this task.

Also observed, independent of this fix: `anchor_suite_is_currently_failing` (the suite's
own meta-test) **panics** rather than failing cleanly —
`cannot read .../src/node.rs: No such file or directory` — confirming the independent
audit's earlier finding (§18) that 3 of 11 anchors reference a file (`src/node.rs`) that no
longer exists (renamed to `node_loop.rs`). This is a pre-existing defect in the test harness
itself, unrelated to and not touched by this fix.

## 8. Global build status

`cargo check`: **unchanged from the R0 checkpoint** — `zero_protocol` (library) compiles
with 0 errors; `zero_protocol` (bin "zero") still fails with the same 6 errors / 3 root
causes already documented in `R0_BUILD_RESTORATION_CHECKPOINT.md` §3
(`tls_transport::connect_tls_guard` missing, `ReputationStore::record_handshake_err`
missing, `transport::self_test` missing) — none of which this task was authorized to fix,
and none of which this fix's own two files' compile status depends on (confirmed: `cargo
check` on the lib target, which does include `node_loop.rs`'s and `daemon.rs`'s *syntax* by
virtue of being read by `cargo check --test <name>`'s dependency resolution, reports no new
errors from either file — the 6 pre-existing bin errors are in unrelated functions
(`build_one_circuit_tls`'s TLS connect call, two `record_handshake_err` call sites, and
`main.rs`'s CLI self-test command) that this fix's guard insertions sit near but do not
touch).

## 9. Global test status

`cargo test --all-targets`: **still blocked**, for the same pre-existing, unrelated reasons
already documented in `R0_BUILD_RESTORATION_CHECKPOINT.md` §2 — `zero` (bin) fails to
compile (§8); `zero_protocol` (lib test) fails with 22 pre-existing `E0509` "cannot move out
of a `Drop` type" errors in `zdil/privacy_filter.rs`'s own test module (unrelated to this
fix); `tests/phase1a_zdil_types_tests.rs` and `tests/phase6_traffic_shaping_tests.rs` both
fail importing a nonexistent `zero_protocol_web` crate (unrelated, pre-existing, previously
documented for one of these two files in the independent audit and now confirmed present in
both). None of these were introduced by, or are related to, this fix.

**The new focused test file could not be executed via plain `cargo test`** — not because of
any defect in the file, but because `cargo test` (confirmed empirically, including with
`--test <name>` and `--lib --test <name>` restrictions) always attempts to pre-build every
`[[bin]]` target first (to support `CARGO_BIN_EXE_*` for any integration test that might
need it), which hits the same pre-existing, unrelated bin-target errors from §8 before any
test in the new file would run. This was independently confirmed executable via `cargo check
--test sec_downgrade_01_handshake_tests` (clean) and via direct `rustc` compilation against
the already-built library artifact (13/13 passed) — see §6.

## 10. Clippy status

`cargo clippy --all-targets --all-features -- -D warnings`: **still blocked**, for the same
pre-existing reasons as §9, plus additional pre-existing pedantic/style lint violations
across the library surfaced by `-D warnings` combined with `--all-features` (dead-code
warnings in `directory.rs`, a `field-reassign-with-default` pattern, deprecated
`chacha20::cipher::Array::from_slice` calls, etc. — none in the two files this task
touched, none newly introduced).

Scoped checks specific to this task's changes:
- `cargo clippy --test sec_downgrade_01_handshake_tests -- -D warnings` — no lints reported
  against the new test file (the overall command still fails to complete, for the §8/§9
  reasons, but nothing was flagged in this file specifically before that failure).
- `daemon.rs`/`node_loop.rs` are bin-only, so `cargo clippy --lib` cannot lint them, and
  `cargo clippy --bin zero` cannot get past the pre-existing compile errors (§8) to reach
  lint analysis at all. **Clippy could not be verified for the two edited files
  specifically** — noted honestly rather than assumed clean. The added code (an `eprintln!`
  + `continue;` pair, and an `if` guard returning `Err(format!(...))`) is small and
  idiomatic, matching patterns already present and presumably already clippy-clean
  elsewhere in the same functions, but this is not empirically confirmed.
- One new, expected warning under plain `cargo check` (not an error, and not visible under
  `-D warnings` today since the bin target already fails to compile before lints run):
  `warning: unused macro definition: send_fallback_0x30` (`node_loop.rs:1791`) — the macro
  body is left in place per the remediation plan's stated preference for the smaller diff
  (§11), now provably unreachable. Flagged as a known follow-up: once the unrelated bin
  blockers are fixed and clippy can run to completion on the bin target, this will need
  either `#[allow(unused_macros)]` or deletion of the dead macro.

## 11. Confirmation that no other remediation was performed

- Critical 2 (privacy log leakage): **not touched.**
- Critical 3 (V3 runtime selection): **not touched.**
- No DHT/`NodeAd` schema change, no `GuardSetMember` schema change, no ZDIL change.
- No legacy module removed or redesigned.
- No new ADR created.
- No minimum-handshake-tier policy for `0x01`/`0x30` **acceptance** was implemented (task
  item 4). Per the remediation plan (`SECURITY_RUNTIME_REMEDIATION_PLAN.md`, Critical 1 §5
  and Summary Table) and re-confirmed here by checking `spec/handshake.md` directly: the
  spec states the underlying security principle plainly ("There is no partial success, no
  fallback suite, no downgrade path. A handshake either completes with a verified
  `auth_tag`, or it does not exist" — spec/handshake.md line 201) for the V3 WireCell
  protocol, and CLAUDE.md's invariant #6 ("never downgrade silently") applies project-wide
  — both of which fully authorize removing the *silent-downgrade-of-an-in-progress-attempt*
  behavior fixed here. Neither document specifies whether a relay/client should refuse to
  ever *initiate* an unauthenticated `0x01`/`0x30` handshake in the first place, what
  consensus parameter or config flag would control that, or how backward compatibility with
  not-yet-upgraded peers should be handled. Per the task's own explicit instruction ("If
  that requires an architectural decision not already resolved by the existing
  specification, STOP and report it instead of inventing policy"), **this determination is
  reported, not implemented.**
- The `send_fallback_0x30!` macro definition (`node_loop.rs`) is left in place,
  unreferenced — not deleted, to keep the diff minimal and reviewable, per the remediation
  plan's own stated preference. Flagged as a known, harmless follow-up (§10).
- `git diff --stat -- src/daemon.rs src/node_loop.rs` — 38 and 22 lines respectively, both
  entirely additive guard/discard code; no other lines in either file were touched.
- One new file added (`tests/sec_downgrade_01_handshake_tests.rs`); no existing test file
  was modified.
- No commit, no push.
