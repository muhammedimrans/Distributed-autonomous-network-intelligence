# Critical 2 — Privacy / Operational Log Leakage Remediation Report

Scope: **Critical 2 only** (privacy/operational log leakage). Builds on top of the
committed Critical 1 work (commit `3d554e5aa1dfc6e610e0ed674ce59145f464a5ee`,
"fix(security): restore build and block handshake downgrade"), which this task did
**not** modify except where a Critical-2 test required tracing through it (it did not).
Critical 3 (V3 runtime selection) is untouched. **Nothing in this task has been
committed or pushed** — see the working-tree diff summary in §5.

---

## 1. Executive summary

The independent audit (`docs/migration/V3_COMPLETE_INDEPENDENT_VALIDATION_AUDIT.md`)
found that live relay and client code logs peer addresses, circuit identifiers,
destination addresses, sequence numbers and raw payload bytes — in combinations
CLAUDE.md explicitly forbids. The remediation plan
(`docs/migration/SECURITY_RUNTIME_REMEDIATION_PLAN.md`) named `src/node_loop.rs` and
`src/daemon.rs` as the confirmed production call sites and directed extending the
existing `src/obs.rs` argument-free counter pattern, not routing values through the
`TelemetryFilter` denylist in `src/observability.rs`.

Following that direction, this task:

- Extended `src/obs.rs` with 9 new closed-enum/argument-free event functions and their
  backing counters (handshake outcome by protocol generation, session/route misses by
  kind, exit-hop traffic by protocol, forward/backward relay counts, transport-send
  failures, inbound-poll receipts, and IP-hop packets by protocol).
- Removed or replaced **every** live production log statement in
  `src/node_loop.rs`, `src/daemon.rs`, `src/forwarder.rs`, `src/reply.rs` and
  `src/hs_relay.rs` that interpolated a peer address, circuit identifier, destination
  address, sequence number, cryptographic key/MAC material, or raw packet payload byte,
  with the corresponding `obs` counter call.
- Fixed `src/ip_pkt.rs::log_ip_packet` — a shared helper called from **six** separate
  production sites in `daemon.rs` alone — which unconditionally printed the tunneled
  traffic's real source IP, real destination IP and byte count on every packet
  crossing a TUN/circuit hop. This was the single highest-severity finding of this
  task (§10 discusses why it was outside the audit's originally-named file list).
- Added a CI regression gate (`scripts/check_privacy_log_fields.sh`, wired into
  `.github/workflows/ci.yml` as job `privacy-log-scan`) that fails when production
  logging in `src/` carries a forbidden identifier field, for any format-specifier
  variant.
- Added `tests/sec_downgrade_02_privacy_log_tests.rs` — 10 regression tests, all
  passing.

## 2. Original leaking call sites

The audit's two named files, `node_loop.rs` and `daemon.rs`, both contained numerous
live sites; the worst are listed here (full enumeration was done file-by-file during
implementation, not preserved as a separate artifact — see §5 for the diff instead).

| File | Site | Leaked |
|---|---|---|
| `node_loop.rs` | V3/classical/PQ/PQ-Auth handshake success/failure branches | peer address (`from`), plus a session-key-derived confirmation MAC printed in cleartext (`[HANDSHAKE-PROBE]` debug lines) |
| `node_loop.rs` | `MSG_CELL`/`MSG_RELAY` replay/malformed/miss branches | circuit id (`cid=`), peer address |
| `node_loop.rs` | `[RELAY_MISS]` handler | **bulk dump of every pending peer's address** (`pending.keys()...collect::<Vec<_>>()`) |
| `node_loop.rs` | `[RELAY_MISS_REPLY]` handler | bulk dump of every `sphinx_routes` key (reply-side equivalent of the above) |
| `node_loop.rs` | Sphinx EXIT, non-IP branch | **entire exit packet converted to a lossy UTF-8 string and printed via `{:?}`** |
| `node_loop.rs` | `sphinx_routes.insert` (both known-cid and new-cid paths) | `dest=`/`from=` correlation — the exact predecessor→successor pairing INV-ROUTE-02 forbids a relay from retaining |
| `node_loop.rs` | `PROBE_DECRYPT` success trace | `cid=`, `matched_client=` (the resolved peer address) |
| `daemon.rs` | Inbound circuit-polling loop | peer address + byte count + first payload byte, every packet |
| `daemon.rs` | Outbound ICMP path (`is_icmp`-gated debug block) | **full circuit hop path** (every relay address in the circuit) + first-hop address + a 4-byte prefix of the Sphinx reply key (cryptographic session material) — fired on *every ICMP packet the client sent* |
| `daemon.rs` | Sphinx-build-failure branch (unconditional, not ICMP-gated) | full hop list with 8-byte relay-public-key prefixes |
| `daemon.rs` | V3 return-cell / congestion-control pong | sequence numbers (`seq=`) — CLAUDE.md's "sequence information" |
| `daemon.rs` | `MSG_SPHINX_REPLY` MAC-search trace | 4 bytes of the reply MAC (cryptographic material) |
| `forwarder.rs` | UDP/TCP reply and forward diagnostics | real internet destination `ip:port`, client reply address |
| `reply.rs` | `forward()` (called from both `node_loop.rs` and `hs_relay.rs`) | destination address + **first raw payload byte, on every single forwarded packet** |
| `hs_relay.rs` (discovered during this task, not in the audit's original file list — see §10) | `handle_relay_payload`'s hop-forward, EXIT and HS-message-dispatch paths | circuit id + destination on every relay forward, reply-key prefix + upstream + cid, and the same raw-payload-as-string dump found in `node_loop.rs` |

## 3. Root cause

Two distinct root causes, both structural:

1. **No enforced boundary between "useful for debugging" and "safe to persist."**
   Every one of these call sites was added as an ad-hoc `println!`/`eprintln!` during
   feature development, with no gate preventing a peer address or circuit id from being
   passed as a format argument. `src/obs.rs` already encoded the correct pattern
   (Rule O-1: argument-free event functions only) but was never extended to cover the
   hot-path relay/daemon/exit code — it only covered `backward_relay_replies` and
   `discards_*` before this task.
2. **A shared helper (`ip_pkt::log_ip_packet`) made the worst leak trivially
   reproducible.** Six call sites in `daemon.rs` alone, plus one in `node_loop.rs`,
   `vpn.rs` and `tun.rs`, called this one function, and every call site inherited its
   src/dst-printing behavior. Fixing the shared function fixed all of them at once —
   and is why this task's actual diff footprint, while large, required no repeated
   reasoning per call site once the pattern was identified.

## 4. Remediation design

Per the task's explicit instruction, the fix is the **obs.rs counter pattern**, not a
larger denylist:

- Every new `obs` event function takes either no arguments or a closed `#[derive(Copy)]`
  enum (`HandshakeKind`, `SessionMissKind`, `ExitTrafficKind`, `IpHopTrafficKind`) —
  never an `IpAddr`, `SocketAddr`, byte slice, or `u32` circuit id. This mirrors the
  pre-existing `DiscardReason` design exactly.
- Granularity is **protocol-generation / traffic-class level**, not
  peer/circuit/packet level: e.g. `event_handshake_ok(HandshakeKind::PqAuth)` records
  "a PQ-authenticated handshake succeeded," never which peer or which circuit.
- `ip_pkt::log_ip_packet` was rewritten from a `println!` of `(label, proto, src, dst,
  len)` to a single call to the new `obs::event_ip_hop_packet(IpHopTrafficKind)` —
  protocol only, never source, destination, or byte count. Its `label` parameter is
  kept (for call-site readability / future direction-specific counters) but is no
  longer used to format anything.
- Where a print carried **no** identifying information (e.g. `"[forwarder] Table full
  ({} flows) — dropping"`, a bind-local port + `io::Error` on a UDP bind failure), it
  was left untouched — this task did not remove safe operational logging.
- `TelemetryFilter::validate_telemetry_payload()` (`src/observability.rs`) was **not**
  used or extended as a substitute for this — it remains exactly as it was before this
  task, per the explicit instruction not to route raw identifiers through it.

## 5. Files changed

```
 .github/workflows/ci.yml |  12 ++
 src/daemon.rs            | 137 ++------------
 src/forwarder.rs         |  29 +--
 src/hs_relay.rs          | 108 +++--------
 src/ip_pkt.rs            |  28 ++-
 src/node_loop.rs         | 268 +++++++--------------------
 src/obs.rs               | 466 +++++++++++++++++++++++++++++++++++++++++++++++
 src/reply.rs             |  20 +-
 8 files changed, 606 insertions(+), 462 deletions(-)
```

New, untracked files (not yet `git add`ed — nothing in this task has been committed):

- `scripts/check_privacy_log_fields.sh` — the CI regression gate.
- `tests/sec_downgrade_02_privacy_log_tests.rs` — the 10 regression tests.

No file was deleted. No file outside this list was touched.

## 6. Logging / API changes

New public API surface, all in `src/obs.rs` (all `#[inline]`, all argument-free or
closed-enum, following the existing `event_discard(DiscardReason)` precedent):

| Function | Argument | Replaces |
|---|---|---|
| `event_forward_relay()` | none | forward-direction relay/reply `println!`s |
| `event_handshake_ok(HandshakeKind)` | closed enum: `V3`/`Classical`/`ClassicalWithCid`/`Pq`/`PqAuth` | per-protocol handshake-success traces |
| `event_handshake_failed(HandshakeKind)` | closed enum | per-protocol handshake-failure traces |
| `event_session_miss(SessionMissKind)` | closed enum: `Cell`/`Relay`/`SphinxReply` | `[RELAY_MISS]`/`[RELAY_MISS_REPLY]` bulk key dumps |
| `event_route_installed()` | none | `sphinx_routes.insert` dest=/upstream= diagnostics |
| `event_exit_forward(ExitTrafficKind)` | closed enum: `Icmp`/`Tcp`/`Udp`/`Other` | EXIT-path byte-count/destination traces |
| `event_transport_send_failed()` | none | `send_to` error traces naming the destination |
| `event_inbound_poll_received()` | none | inbound-loop "received N bytes from X" trace |
| `event_ip_hop_packet(IpHopTrafficKind)` | closed enum: `Icmp`/`Tcp`/`Udp` | `ip_pkt::log_ip_packet`'s src/dst `println!` |

Each has a matching `ObsCounters`/`ObsSnapshot` field and a Prometheus `# HELP`/`# TYPE`
block in `render_prometheus()`. No metric label or HELP text contains a peer, circuit,
or destination identifier — this was verified both by the pre-existing internal
`obs::tests::prometheus_output_carries_no_prohibited_label` test (extended to cover the
new functions) and by an equivalent external test in the new file (Test 9, §8).

**Self-correction found during verification (§9):** two HELP strings this task
originally added ("...route/circuit-table entries installed", "...TUN/circuit hop...")
and one metric label value (`"classical_with_cid"`, for `HandshakeKind::ClassicalWithCid`)
contained the substring `cid`/`circuit`, which the module's own pre-existing invariant
test forbids. Both were reworded (HELP text: "route table entries" / "TUN/relay hop";
label: `"classical_hinted"`) without changing the Rust enum/field names. This was
caught by the new test suite itself (Test 9 failed before the fix) and is disclosed
here rather than silently absorbed into §5's diff.

## 7. CI privacy regression check

`scripts/check_privacy_log_fields.sh`, wired into `.github/workflows/ci.yml` as job
`privacy-log-scan` (runs on every push/PR, no dependency on the `build` job so it
still runs even though `build` itself is blocked by the pre-existing R0 issues — see
§9).

Design:

```
PATTERN='\b(from|peer|dest|dst|cid|circuit_id|upstream|downstream)=\{'
grep -rnE "$PATTERN" src/
```

- Scoped to `src/` only — tests, docs, `document/`, `version2/` and the script itself
  are excluded, satisfying "target production logging patterns, not tests or
  documentation."
- Matches the label followed by `={` (a Rust format-placeholder open brace) rather
  than the literal `={}` the task's example list uses, so it also catches
  format-specifier variants like `cid={:#010x}` or `dst={:?}` — one of the real leaks
  found in this task (`hs_relay.rs`'s `cid={:#010x}`) used exactly this shape and
  would have been missed by an exact-`={}` match.
- Word-boundary on the left so `cidx=`, `reply_dest=`, `srtt=` don't false-positive —
  verified by manual test against the current codebase (§9) and by Test 1's real
  execution against every touched file.
- Prose in doc comments describing example packets (e.g. `forwarder.rs`'s header
  comment `dst=8.8.8.8`) does not match, because it uses concrete example values, not
  the `={` placeholder syntax.
- Superseded the existing but overly-narrow `log-field-scan` draft in
  `version2/phase-08-wave0/CI_ADDITIONS.yml` (never merged into `ci.yml`), which only
  matched *paired* identifiers (`from=.*upstream=`) and would not have caught a single
  `dest={}` on its own, per the finding already recorded in
  `SECURITY_RUNTIME_REMEDIATION_PLAN.md`. That draft file was left untouched — this
  task added a new, separate job rather than editing or removing the un-merged draft.
- Accepts an optional directory argument (default `src/`) purely so the test suite can
  point it at an isolated fixture directory (Test 10) without ever touching the real
  source tree; CI itself always invokes it with no arguments.

Verified directly (not just via the test suite) against the real repository:

```
$ ./scripts/check_privacy_log_fields.sh
OK: no forbidden identifier field found in src/ production logging.
```

## 8. Focused test results

`tests/sec_downgrade_02_privacy_log_tests.rs` — 10/10 passing. Per the task's
acknowledgment that `cargo test` cannot build the `zero` bin target (unrelated
pre-existing R0 blockers, §9) or the lib in test-cfg (a *separate* set of unrelated
pre-existing errors discovered during this task's verification, §9), this file was
compiled and executed directly against the built library rlib, following the same
methodology `tests/sec_downgrade_01_handshake_tests.rs` established:

```
$ cargo build --lib
$ rustc --edition 2021 --crate-name sec_downgrade_02_privacy_log_tests \
    --test tests/sec_downgrade_02_privacy_log_tests.rs \
    --extern zero_protocol=target/debug/deps/libzero_protocol-<hash>.rlib \
    --extern tempfile=target/debug/deps/libtempfile-<hash>.rlib \
    -L dependency=target/debug/deps -o <out>
$ CARGO_MANIFEST_DIR=$(pwd) <out> --test-threads=1

running 10 tests
test ci_privacy_scan_detects_injected_forbidden_pattern_in_fixture ... ok
test daemon_inbound_logging_no_longer_logs_peer_address_and_byte_count ... ok
test no_production_log_emits_peer_ip_and_byte_count ... ok
test no_production_log_emits_peer_ip_and_circuit_id ... ok
test no_production_log_emits_raw_packet_payload ... ok
test no_production_log_emits_source_and_destination_together ... ok
test privacy_safe_counters_remain_functional ... ok
test route_insertion_no_longer_logs_source_and_destination ... ok
test v3_replay_rejection_no_longer_logs_peer_ip ... ok
test v3_session_miss_no_longer_logs_peer_ip_and_cid ... ok

test result: ok. 10 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```

Mapping to the task's 10 required tests:

1. **No peer IP + circuit ID together** — `no_production_log_emits_peer_ip_and_circuit_id`: structural scan (mirroring the CI regex) across every touched file.
2. **No source + destination together** — `no_production_log_emits_source_and_destination_together`: asserts `ip_pkt::log_ip_packet`'s body no longer prints or even reads `src_ip`/`dst_ip`, and routes through `event_ip_hop_packet`.
3. **No peer IP + per-circuit byte count** — `no_production_log_emits_peer_ip_and_byte_count`: asserts the removed `daemon.rs` string and the presence of `event_inbound_poll_received`.
4. **No raw packet payload** — `no_production_log_emits_raw_packet_payload`: asserts the removed `{:?}`-payload-dump patterns in `node_loop.rs`/`hs_relay.rs` and the removed first-payload-byte trace in `reply.rs`.
5. **V3 replay rejection no longer logs peer IP** — `v3_replay_rejection_no_longer_logs_peer_ip`.
6. **V3 session miss no longer logs peer IP + CID** — `v3_session_miss_no_longer_logs_peer_ip_and_cid`: also asserts the bulk `pending_keys=`/`RELAY_MISS_REPLY` dumps are gone.
7. **Route insertion no longer logs source + destination** — `route_insertion_no_longer_logs_source_and_destination`: covers all three independent call sites (`node_loop.rs` known-cid and new-cid paths, `hs_relay.rs`'s hop-forward path).
8. **Daemon inbound logging no longer logs peer address + byte count** — `daemon_inbound_logging_no_longer_logs_peer_address_and_byte_count`.
9. **Privacy-safe counters/events remain functional** — `privacy_safe_counters_remain_functional`: real execution (not structural) against `zero_protocol::obs`'s public API — every new event function increments its counter, and `render_prometheus()`'s output is independently re-checked against OBS-T02's forbidden-label list from outside the crate.
10. **CI privacy scan detects a deliberately injected forbidden pattern in a fixture** — `ci_privacy_scan_detects_injected_forbidden_pattern_in_fixture`: real subprocess execution of `scripts/check_privacy_log_fields.sh` against two isolated `tempfile` fixture directories — one with an injected `cid={} from={}` pattern (must fail, with the offending field named in stderr) and one clean (must pass).

`tests/sec_downgrade_01_handshake_tests.rs` (Critical 1) was re-run against the rebuilt
library after all Critical 2 changes: **13/13 still passing, unchanged** — confirms
§11's non-regression claim directly rather than by inspection alone.

## 9. Global build/test/clippy status

| Check | Result |
|---|---|
| `cargo check --lib` | **Clean.** No errors, no new warnings. |
| `cargo check --bin zero` | **6 pre-existing errors, unchanged from before this task.** All 6 are the R0-checkpoint blockers already documented in `docs/migration/R0_BUILD_RESTORATION_CHECKPOINT.md` (`connect_tls_guard` missing, `transport::self_test` missing ×2, `record_handshake_err` missing ×2, plus the type-annotation error cascading from `connect_tls_guard`). Verified identical before and after every edit round in this task — no new error was introduced. |
| `cargo test --all-targets` | **Blocked**, for two independent, both pre-existing, reasons: (1) the same 6 bin-target errors above; (2) `cargo test --lib` (test-cfg build) separately fails on 22 unrelated errors in `src/onion_fwd.rs`, `src/onion_bwd.rs` and `src/zdil/privacy_filter.rs` (missing `V3SessionKeys` fields, a `Drop`-trait move-out error) — **discovered during this task's verification**, not present in any prior R0/Critical-1 report, and not touched by this task. Per the task's instruction, this was **not** fixed. |
| `cargo clippy --all-targets --all-features -- -D warnings` | **Blocked** by 143 pre-existing lint violations across unrelated files (`packet.rs`, `bridge.rs`, `transport.rs`, `credentials.rs`, `link_handshake.rs`, `mtu.rs`, `hs_v3.rs`, `proof_of_relay.rs`, `zdil/*.rs`, etc.) plus the same lib-test-cfg errors as above. **Confirmed zero clippy findings in any file this task touched** (`obs.rs`, `ip_pkt.rs`, `node_loop.rs`, `daemon.rs`, `forwarder.rs`, `reply.rs`, `hs_relay.rs` do not appear anywhere in the clippy error output). |
| `scripts/check_privacy_log_fields.sh` | **Passes** against the real repository. |
| Focused Critical-2 tests (10) | **10/10 passing** (direct rustc execution, §8). |
| Focused Critical-1 tests (13) | **13/13 still passing**, unchanged (re-run after this task's edits). |
| `.github/workflows/ci.yml` YAML validity | Parses successfully (`python3 -c "import yaml; yaml.safe_load(...)"`). |

This task does **not** claim full end-to-end privacy verification of the running
daemon/relay binary — the binary still cannot build, for reasons predating this task
and outside its scope.

## 10. Remaining privacy risks

- **`hs_relay.rs` was not in the audit's or the task's originally-named file list**,
  but was fixed here because (a) it is directly called from `node_loop.rs`'s relay
  resolution path this task was asked to fix, (b) it is confirmed active/production
  code (not a legacy dead path), and (c) it contained some of the most severe findings
  of the entire task (raw payload dumped as a lossy-UTF8 debug string, a partial reply
  key printed in cleartext). Leaving it unfixed would also have made the new CI gate
  fail immediately against currently-committed code. This is disclosed as a scope
  expansion beyond the task's explicit Step-1 file list, made necessary by what Step 1
  itself required ("enumerate every LIVE logging call site identified by the audit")
  once tracing led into this file.
- **`src/observability.rs`'s `TelemetryFilter`** is unchanged. It remains a
  denylist-based validator with no confirmed production caller (same finding as the
  original audit) — this task did not wire it in, per the explicit instruction not to
  use it as a substitute for the obs.rs pattern, and did not remove it either (out of
  scope: no legacy-module deletion).
- **`src/zdil/privacy_filter.rs`** — inspected per Step 1; confirmed to have zero
  production callers (same conclusion as the original audit and as `R0_REMEDIATION_LEDGER.md`).
  Left untouched; not wired in (ZDIL wiring is explicitly out of scope).
- **The three `0x31`-handler lines Critical 1 owns still print `from` (peer IP).**
  Specifically: `"...0x31 no certificate loaded — discard (no fallback) from {}"`,
  `"...0x31 wrong expected_node_id from {} — discard"`, and
  `"...0x31 certificate expired — discard (no fallback) from {}"` in `node_loop.rs`.
  These were deliberately **not** touched — see §11.
- **No exhaustive full-repo sweep was performed.** This task fixed every site matching
  the CI script's pattern in the six files it touched (verified: the CI script passes
  against the whole `src/` tree, not just these six files), and traced one level of
  call-graph beyond the named files (`node_loop.rs` → `hs_relay.rs`, `daemon.rs`/
  `node_loop.rs` → `reply.rs::forward`, `node_loop.rs`/`daemon.rs`/`hs_relay.rs` →
  `ip_pkt::log_ip_packet`). A file with a live logging leak that has **no** call-path
  from any of the six named/discovered files and does not match the CI regex's label
  set (e.g., a leak using a different English word than the eight listed) would not
  have been found by this task.
- **`bind`** (the node's own local listen-address string) is printed extensively
  throughout `node_loop.rs`/`daemon.rs` and was left untouched everywhere. This is
  operator-configured local identity, not a peer/client identifier, and is outside
  CLAUDE.md's forbidden list (which is about client IPs, destinations, and circuit/session
  identifiers — not the relay's own bind address, which an operator already knows).

## 11. Confirmation Critical 1 was not regressed

- `git diff` confirms no line inside the two `0x31`-handler hard-discard blocks
  Critical 1 added (missing-certificate and expired-certificate branches) was modified
  by this task — the 3 `from`-printing lines noted in §10 are exactly the ones
  Critical 1's own report already disclosed as "not addressed as this is a different
  concern" and remain byte-for-byte as Critical 1 left them.
- `tests/sec_downgrade_01_handshake_tests.rs`, rebuilt and re-run against the library
  after all Critical 2 edits, still passes 13/13 (§8) — this is a direct behavioral
  check, not just a diff inspection.
- No edit in this task touched `daemon.rs`'s `SEC-DOWNGRADE-01`-tagged guard blocks
  (`build_one_circuit`, `build_one_circuit_tls`) — confirmed via
  `grep -n SEC-DOWNGRADE-01 src/daemon.rs`, all three occurrences still present,
  unmodified.
- Critical 1's commit (`3d554e5aa1dfc6e610e0ed674ce59145f464a5ee`) was not amended,
  reset, or rebased — `git log` shows it as the direct parent of this task's (uncommitted)
  working-tree changes.

## 12. Confirmation Critical 3 was not touched

- `git diff --stat -- src/guard.rs src/node_ads.rs` — empty.
- `daemon.rs`'s `use_tls` runtime-selection decision and `build_one_circuit_v3` were
  not touched — the only `daemon.rs` hunks in this task's diff are inside the inbound
  circuit-polling loop, the outbound ICMP/Sphinx send path, and the
  `MSG_SPHINX_REPLY`/congestion-pong inbound handlers, none of which overlap the V3
  runtime-selection logic identified in `SECURITY_RUNTIME_REMEDIATION_PLAN.md`'s
  Critical 3 section.
- No ADR was added or changed (`git diff --stat -- document/decisions/` empty).
- No wire format, cell geometry, or cryptographic algorithm was changed — every edit
  in this task either removed a log statement, replaced it with an `obs` counter call,
  or added a new counter/test/CI-script file.

---

**Not done, as instructed:** this report has not been committed or pushed, and
Critical 3 has not been started. `git status --porcelain` at the time of writing this
report:

```
 M .github/workflows/ci.yml
 M src/daemon.rs
 M src/forwarder.rs
 M src/hs_relay.rs
 M src/ip_pkt.rs
 M src/node_loop.rs
 M src/obs.rs
 M src/reply.rs
?? docs/migration/CRITICAL_PRIVACY_LOG_REMEDIATION_REPORT.md
?? scripts/check_privacy_log_fields.sh
?? tests/sec_downgrade_02_privacy_log_tests.rs
```
