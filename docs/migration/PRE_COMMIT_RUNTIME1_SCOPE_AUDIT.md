# Pre-Commit Scope Audit — RUNTIME-1 (Build Restoration)

**Read-only audit. No code was modified. Nothing was committed or pushed.**

**Baseline:** `940fdab` — feat(runtime): enforce V3 capability and no-downgrade
**Audited against:** current uncommitted working-tree changes only.

**Final recommendation: SAFE TO COMMIT** (see §6).

---

## 1. Changed Files

`git status` / `git diff --stat` (re-run fresh for this audit):

```
Changes not staged for commit:
	modified:   src/tls_transport.rs
	modified:   src/transport.rs

Untracked files:
	docs/migration/CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md
	docs/migration/POST_C3_V3_RUNTIME_CONFORMANCE_AUDIT.md
	docs/migration/POST_C3_V3_RUNTIME_REMEDIATION_PLAN.md
	docs/migration/RUNTIME-1_BUILD_RESTORATION_COMPLETION_REPORT.md

 src/tls_transport.rs | 44 ++++++++++++++++++++++++++++++++++++++++++++
 src/transport.rs     | 39 +++++++++++++++++++++++++++++++++++++++
 2 files changed, 83 insertions(+)
```

`git diff --check` (whitespace/conflict-marker check): **clean, no output, exit code 0.**

**Note on untracked files beyond RUNTIME-1's declared scope:** `git status` shows four
untracked files, not three.
`docs/migration/CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md` is a pre-existing, unrelated
planning document that has been present and untracked since before this entire audit
engagement began — it must never be staged in any commit in this engagement, RUNTIME-1
included. `docs/migration/POST_C3_V3_RUNTIME_CONFORMANCE_AUDIT.md` and
`docs/migration/POST_C3_V3_RUNTIME_REMEDIATION_PLAN.md` are real deliverables from the two
phases immediately preceding RUNTIME-1 in this engagement, written and left uncommitted per
their own explicit "Do NOT commit" instructions at the time — they are not part of
RUNTIME-1's scope and this audit does not evaluate them; a future commit for RUNTIME-1
should stage only the three files listed in this task's "Expected implementation scope"
(§0 above), not these three unrelated untracked files.

---

## 2. Hunk Classification

Both modified files contain exactly **one hunk each**, both pure insertions (`git diff`
shows zero `-` lines in either file — confirmed by filtering the diff for removed lines,
which produced no output for either file). There is nothing in either diff beyond the one
expected addition.

| File | Hunk | Classification |
|---|---|---|
| `src/tls_transport.rs` | +44 lines: `pub async fn connect_tls_guard(...)`, inserted after the `// ── Legacy Compatibility Helpers ──` heading, immediately before the pre-existing `GuardTlsListener` struct | **A. RUNTIME-1 SAFE RESTORATION** |
| `src/transport.rs` | +39 lines: `pub fn self_test() -> bool`, inserted immediately before the pre-existing `#[cfg(test)] pub fn wrap(...)` dispatcher | **A. RUNTIME-1 SAFE RESTORATION** |
| `docs/migration/RUNTIME-1_BUILD_RESTORATION_COMPLETION_REPORT.md` | new file, RUNTIME-1's own completion report | **B. DOCUMENTATION** |

**No hunk falls into category C (UNEXPECTED / UNRELATED).** The two source-file hunks
match the declared scope exactly (`connect_tls_guard` restoration only;
`transport::self_test()` restoration only) with no incidental edits, reformatting, or
drive-by changes anywhere else in either file.

---

## 3. Scope Verification Against the Forbidden List

Checked by diffing the exact file list and grepping the diff content, not by trusting the
prior completion report's own claims:

| Forbidden area | File(s) that would show it | Result |
|---|---|---|
| Transcript binding | `handshake_runtime.rs`, `transcript.rs` | Not in `git diff --name-only` output — **absent** |
| Consensus-hash changes | `handshake_runtime.rs`, `daemon.rs`, `node_loop.rs` | Not in diff — **absent** |
| Handshake changes | `handshake_runtime.rs`, `handshake_engine.rs` | Not in diff — **absent** |
| `require_v3` changes | `config.rs`, `daemon.rs` | Not in diff — **absent** |
| Path-selection changes | `directory.rs`, `path_selection.rs` | Not in diff — **absent** |
| Health-monitor changes | `daemon.rs` (`spawn_health_monitor`) | Not in diff — **absent** |
| TCP/UDP return-path changes | `forwarder.rs`, `node_loop.rs` | Not in diff — **absent** |
| Hidden-service changes | `hs_circuit.rs`, `intro_circuit.rs`, `rendezvous_circuit.rs`, `hs_vanguard.rs` | Not in diff — **absent** |
| ZDIL changes | `src/zdil/*` | Not in diff — **absent** |
| Legacy deletion | any file, `-` lines | Both diffs contain **zero deleted lines** in total (checked directly) — **absent** |
| Reputation penalty policy changes | `reputation.rs` | Not in diff — **absent**; also confirmed no occurrence of `DELTA_`, `record_handshake_err`, or `penalty` anywhere in the diff text itself |

`git diff --name-only` returns exactly `src/tls_transport.rs` and `src/transport.rs` — no
other tracked file changed. Every item on the forbidden list is confirmed clean by direct
inspection of this run's diff, independent of the completion report's own §11.

---

## 4. Behavior-Preservation Evidence

### `connect_tls_guard`

- **Pure addition, confirmed:** the diff for `src/tls_transport.rs` contains zero removed
  or modified lines — `TlsTransport`, `ZeroTransport`, `TransportConn`, `TlsConn`,
  `TlsListener`, `GuardTlsListener`, `GuardTlsSession`, and every helper function
  (`send_cell_to_stream`, `recv_cell_from_stream`, `run_tls_udp_bridge`, etc.) are
  byte-for-byte identical to `940fdab`.
- **Compared against the existing compatible pattern, directly re-read for this audit:**
  the new function's TLS `ClientConfig` construction (TOFU via `TofuVerifier` when
  `cert_der` is empty; single pinned root cert via `RootCertStore` when non-empty; TLS 1.3
  only; same ALPN list `[h2, http/1.1]`) is structurally identical to the pre-existing,
  unmodified `TlsTransport::connect` (lines 241-280 of the current file, unchanged since
  `940fdab`) — same `TofuVerifier::load_or_create`, same
  `ClientConfig::builder_with_protocol_versions(&[&TLS13])` call shape, same
  `.dangerous().with_custom_certificate_verifier(...)` / `.with_root_certificates(...)`
  branch structure. No new certificate-verification logic was written; the existing
  `TofuVerifier` type (unmodified) is reused as-is.
- **No V3 transport abstraction was redesigned, confirmed directly:** `ZeroTransport`
  (trait), `TransportConn` (trait), `TransportListener` (trait), and `TlsTransport`'s own
  `connect`/`listen` methods are unchanged — `connect_tls_guard` does not implement any of
  these traits, does not return `Box<dyn TransportConn>`, and is not registered anywhere as
  a `TransportId`/`ZeroTransport` implementation. It sits entirely inside the pre-existing
  "Legacy Compatibility Helpers" section (a section that already existed in `940fdab`,
  containing `GuardTlsListener`/`GuardTlsSession`, i.e. this section was already understood
  in the baseline as a deliberate, separate, non-abstracted compatibility layer — the new
  function is its client-side mirror, not a new concept).
  `_server_name`'s irrelevance to security (cited in the new function's own doc comment) is
  independently confirmed in this audit by re-reading `TofuVerifier::verify_server_cert`
  (`tls_transport.rs:150-174`, unmodified): its `_server_name: &ServerName<'_>` parameter is
  prefixed with an underscore and never read in the function body — the doc comment's claim
  is accurate, not just asserted.

### `transport::self_test`

- **Pure addition, confirmed:** the diff for `src/transport.rs` contains zero removed or
  modified lines — `TransportId`, `ObfsTransport`, `derive_obfs_mask_key`, `obfs4_wrap`/
  `obfs4_unwrap`, `tls_wrap`/`tls_unwrap`, `http_wrap`/`http_unwrap`, `RawUdpListener`,
  `RawUdpConn`, and the `#[cfg(test)]`-gated `wrap`/`unwrap`/`derive_transport_key`
  dispatchers are byte-for-byte identical to `940fdab`.
- **Diagnostic/self-test only, confirmed by call-site check, not just by the function's own
  doc comment:** `grep -rn "transport::self_test"` across `src/*.rs` returns exactly two
  call sites, both in `main.rs`, both inside CLI subcommand match arms (`Some("transport")`
  and `Some("sphinx")`). No call from `node.rs`/`client.rs`/`daemon.rs`/`node_loop.rs` or
  any other runtime-path file exists.
- **No runtime transport semantics changed:** `self_test()` only calls
  `obfs4_wrap`/`obfs4_unwrap`/`tls_wrap`/`tls_unwrap`/`http_wrap`/`http_unwrap` — all four
  are pre-existing, unmodified, non-test-gated `pub fn`s already used elsewhere in the
  crate's real (non-test) transport-wrapping paths. `self_test()` calls them read-only, in
  a local round-trip, and discards the results; it introduces no new wire format, no new
  constant that affects encoding/decoding elsewhere, and no side effect beyond an
  `eprintln!` on failure.

---

## 5. Root Cause 3 — Confirmed Intentionally Unresolved

- **No code change:** `src/reputation.rs` does not appear in `git diff --name-only`.
  Confirmed absent from the diff entirely — not merely absent of a `record_handshake_err`
  addition, but the file has zero changes of any kind.
- **Documented as DEFERRED:** `RUNTIME-1_BUILD_RESTORATION_COMPLETION_REPORT.md` §3 states
  this explicitly and gives the reasoning (no established `DELTA_HANDSHAKE_ERR`/
  `DELTA_HANDSHAKE_FAIL` constant anywhere in the codebase; the closest sibling pair,
  `DELTA_CIRCUIT_OK`/`DELTA_CIRCUIT_FAIL`, is a 10x asymmetry specific to whole-circuit
  outcomes with no formula that generalizes to a per-hop handshake value without guessing).
- **No invented penalty magnitude, confirmed by direct grep of the diff:** searching the
  diff text itself for `DELTA_`, `record_handshake_err`, and `penalty` returns no matches —
  the deferral is not just claimed in prose, no trace of an attempted or partial magnitude
  choice exists anywhere in the actual changed lines.
- **Remaining blocker, re-verified fresh in this audit (not taken from the prior report):**
  `cargo check --bin zero` still reports exactly 2 errors, both `E0599: no method named
  record_handshake_err found for mutable reference &mut ReputationStore`, at
  `src/daemon.rs:4179` and `src/daemon.rs:3822` — the same two call sites documented in the
  completion report, unchanged. `daemon.rs` itself is not part of this diff (both call
  sites already existed, unmodified, calling a not-yet-existing method — that is the
  pre-existing baseline condition this task inherited, not something this diff touches).

---

## 6. Build Comparison

Re-run fresh for this audit, independent of the completion report's own numbers:

**`cargo check --lib`:**
```
warning: `zero_protocol` (lib) generated 55 warnings (run `cargo fix --lib -p zero_protocol` to apply 15 suggestions)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 7.73s
```
Clean — 55 warnings, 0 errors. Identical to the pre-RUNTIME-1 baseline (`cargo check --lib`
passed clean before this task's changes too, per the RUNTIME-1 report's own §1 baseline
capture, and library behavior is untouched since both new functions are additive-only).

**`cargo check --bin zero`:**
```
error[E0599]: no method named `record_handshake_err` found for mutable reference `&mut ReputationStore` in the current scope
    --> src/daemon.rs:4179:21
error[E0599]: no method named `record_handshake_err` found for mutable reference `&mut ReputationStore` in the current scope
    --> src/daemon.rs:3822:25
error: could not compile `zero_protocol` (bin "zero") due to 2 previous errors; 61 warnings emitted
```
**Error count: 6 (pre-RUNTIME-1 baseline) → 2 (current).** Confirmed both remaining errors
are exclusively `record_handshake_err` (`E0599`) at the two known, unchanged call sites — no
`connect_tls_guard` or `transport::self_test` error appears anywhere in this output, and no
new error type was introduced. Warning count (61) is unchanged from the pre-RUNTIME-1
baseline. Neither new function appears anywhere in the warning list.

This matches the completion report's own §6/§7 exactly — independently reproduced, not
merely re-quoted.

---

## Final Recommendation

# SAFE TO COMMIT

Both source hunks are pure, minimal, additive restorations that match RUNTIME-1's declared
scope exactly, touch no forbidden area, delete nothing, and are demonstrably
behavior-preserving (zero lines removed or modified in either file; both new functions are
call-site-isolated — one has a single caller not otherwise executed by runtime paths, the
other has two callers that are both CLI-diagnostic-only). Root Cause 3 remains correctly and
verifiably unresolved with no invented policy. The binary still does not compile
(`cargo check --bin zero` fails with 2 errors), which is the expected, documented, and
explicitly sanctioned state for this phase — not a defect in what was committed.

A future RUNTIME-1 commit should stage only:
- `src/tls_transport.rs`
- `src/transport.rs`
- `docs/migration/RUNTIME-1_BUILD_RESTORATION_COMPLETION_REPORT.md`

and must **not** include `docs/migration/CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md` or the two
unrelated prior-phase untracked reports (`POST_C3_V3_RUNTIME_CONFORMANCE_AUDIT.md`,
`POST_C3_V3_RUNTIME_REMEDIATION_PLAN.md`), consistent with this engagement's established
per-phase commit discipline.

---

*This audit modified no code, staged nothing, committed nothing, and pushed nothing.*
