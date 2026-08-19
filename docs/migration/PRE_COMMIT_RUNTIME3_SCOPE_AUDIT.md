# Pre-Commit Scope Audit — RUNTIME-3 (V3-Native Health Monitoring)

**Read-only audit. No code was modified. Nothing was committed or pushed.**

**Baseline:** `dea867d` — fix(crypto): bind V3 handshake to verified consensus
**Audited against:** current uncommitted working-tree changes only.

**Final recommendation: SAFE TO COMMIT** (see §7).

---

## 1. Git State

```
$ git status
On branch claude/zero-protocol-v3-audit-8kxac9
Your branch is ahead of 'origin/...' by 9 commits.

Changes not staged for commit:
	modified:   src/daemon.rs
	modified:   src/ip_pkt.rs

Untracked files:
	docs/migration/CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md
	docs/migration/POST_C3_V3_RUNTIME_CONFORMANCE_AUDIT.md
	docs/migration/POST_C3_V3_RUNTIME_REMEDIATION_PLAN.md
	docs/migration/RUNTIME-3_V3_HEALTH_MONITOR_COMPLETION_REPORT.md
	tests/runtime3_v3_health_monitor_tests.rs

$ git diff --stat
 src/daemon.rs | 82 ++++++++++++++++++++++++++++++++++++++++++++++++-----------
 src/ip_pkt.rs | 44 ++++++++++++++++++++++++++++++++
 2 files changed, 111 insertions(+), 15 deletions(-)

$ git diff --check
(clean, no output, exit 0)
```

**Note on untracked files beyond Runtime-3's declared scope:** three untracked files
predate this task — `CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md` (pre-existing, unrelated,
must never be staged in any commit in this engagement),
`POST_C3_V3_RUNTIME_CONFORMANCE_AUDIT.md` and `POST_C3_V3_RUNTIME_REMEDIATION_PLAN.md`
(real deliverables from the two phases preceding Runtime-1, left uncommitted per their own
instructions at the time). A future Runtime-3 commit should stage only the four files
listed in this task's "Expected Runtime-3 scope" — `src/daemon.rs`, `src/ip_pkt.rs`,
`tests/runtime3_v3_health_monitor_tests.rs`, and
`docs/migration/RUNTIME-3_V3_HEALTH_MONITOR_COMPLETION_REPORT.md` — not these three.

---

## 2. Hunk Classification

Both modified files contain exactly **one hunk each**.

### `src/daemon.rs` — one hunk, `spawn_health_monitor`'s ping-send block only

```diff
@@ -541,27 +541,79 @@ fn spawn_health_monitor(
```

Every removed line reappears verbatim (only re-indented) inside the new `else` arm —
confirmed by diffing the removed-line set against the added `else` arm's content
line-by-line: `RelayPayload::Ping`, `path_to_sphinx_hops`, `pad_to_cell`,
`build_sphinx_packet`, `MSG_SPHINX`, `socket.send_to(...)` all present, unchanged, in the
same relative order. **Nothing outside the `let sent = { ... };` block was touched** — no
other line in `spawn_health_monitor`, and no other function in the ~4,800-line file,
appears in this diff.

**Classification: A. Runtime-3 health-monitor implementation.**

### `src/ip_pkt.rs` — one hunk, pure addition

```diff
@@ -145,6 +145,50 @@ pub fn is_icmp_echo_request(pkt: &[u8]) -> bool {
```

Zero `-` lines (confirmed: `git diff -- src/ip_pkt.rs | grep '^-' | grep -v '^---'` returns
nothing). One new function, `build_icmp_echo_request`, inserted between the pre-existing
`is_icmp_echo_request` and `build_icmp_echo_reply` — the mirror-image request-builder for
an already-existing reply-builder. Directly and only required by the V3 health probe (its
sole caller is the new `daemon.rs` hunk above).

**Classification: A. Runtime-3 health-monitor implementation** (matches the task's own
scope description for this file: "only changes directly required by the V3 health probe").

### `tests/runtime3_v3_health_monitor_tests.rs` — new file

Untracked, new. Contains only Runtime-3-scoped tests (10 tests, all mapped to this task's
14 required items — see the completion report §8). No changes to any other test file in
this diff.

**Classification: B. Runtime-3 test.**

### `docs/migration/RUNTIME-3_V3_HEALTH_MONITOR_COMPLETION_REPORT.md` — new file

**Classification: C. Runtime-3 documentation.**

**No hunk falls into category D (Unexpected/unrelated).**

---

## 3. Verification: Zero Changes to Protected Areas

Checked by diffing the exact file list, not by trusting the completion report's own claims:

| Protected area | File(s) that would show it | Result |
|---|---|---|
| Runtime-2 transcript binding | `daemon.rs`'s `build_one_circuit`/`build_one_circuit_v3`, `node_loop.rs` | Not in this diff's hunk (confined to `spawn_health_monitor`, a different function); `node_loop.rs` not in `git diff --name-only` at all — **zero changes** |
| Critical-1 downgrade protection | `handshake_codec.rs`, `daemon.rs`'s 0x31 handler | Not in diff — **zero changes** |
| Critical-2 privacy logging | `obs.rs`, `ip_pkt.rs`'s `log_ip_packet` | `ip_pkt.rs` changed, but the diff is confined to the new `build_icmp_echo_request` function (added *after* `is_icmp_echo_request`, *before* `build_icmp_echo_reply`) — `log_ip_packet` itself (further down the file) does not appear in the diff — **zero changes to the logging function** |
| C3-1 L4 retirement | `privacy.rs`, `path_selection.rs` | Not in diff — **zero changes** |
| C3-2 ML-KEM identity | `node_install.rs`, `relay_publish.rs`, `dirauth/intake.rs` | Not in diff — **zero changes** |
| C3-5/6/7 require_v3/path eligibility | `directory.rs`, `config.rs` | Not in diff — **zero changes**. `daemon.rs`'s rebuild-dispatch code (which *reads* `require_v3` and calls `select_path_require_v3`/`build_one_circuit_v3`) is textually adjacent to the changed hunk but outside its line range (starts well after line 620; the diff ends at line 620) |
| TCP/UDP return path | `forwarder.rs`, `node_loop.rs`'s exit-forwarding | Not in diff — **zero changes** |
| Hidden services | `hs_circuit.rs`, `intro_circuit.rs`, `rendezvous_circuit.rs`, `hs_vanguard.rs` | Not in diff — **zero changes** |
| ZDIL | `src/zdil/*` | Not in diff — **zero changes** |
| Transport architecture | `transport.rs`, `tls_transport.rs` | Not in diff — **zero changes** |
| WireCell geometry | `wire_cell.rs` (frozen constants, `TransportHeader`/`RoutingHeader` layout) | Not in diff — **zero changes**; the new code only *calls* `wire_cell`'s existing `compute_header_mac`/`WireCell` types via `onion_fwd`, does not modify them |
| Onion crypto | `onion_fwd.rs`, `onion_bwd.rs`, `transcript.rs`, `handshake_engine.rs`, `handshake_runtime.rs` | Not in diff — **zero changes**; the new code only *calls* `onion_fwd::build_client_forward_cell` (pre-existing, unmodified) |
| Legacy deletion | any file, `-`-only hunks | Zero lines were net-deleted in either file (daemon.rs's removed lines all reappear verbatim; ip_pkt.rs is pure addition) — **zero deletions** |
| Reputation policy | `reputation.rs` | Not in diff — **zero changes**; the new V3-arm code calls no `record_handshake_*`/`record_circuit_*` method at all (deliberate, per the completion report §3-5) |

`git diff --name-only` returns exactly `src/daemon.rs` and `src/ip_pkt.rs` — no other
tracked file changed. Every protected area is confirmed untouched by direct inspection of
this run's diff, independent of the completion report's own §11.

---

## 4. Runtime-3 Behavior — Verified Directly Against Current Source

Re-read fresh (`sed -n '541,620p' src/daemon.rs`), not taken from the completion report:

1. **`circ.is_v3_ready()` selects the V3 health path** — confirmed: `if circ.is_v3_ready() {`
   is the branch condition, line-for-line as claimed.
2. **The V3 path uses the existing V3 ICMP round trip** — confirmed:
   `crate::ip_pkt::build_icmp_echo_request(idx as u16, seq as u16)` builds the probe;
   `crate::onion_fwd::build_client_forward_cell(v3_sess, circ.v3_cid, circ.v3_epoch, v3_seq,
   &icmp_pkt)` — the same pre-existing function real V3 user traffic uses — builds the cell.
3. **No `MSG_SPHINX` in the V3 arm** — confirmed by direct reading: the `if
   circ.is_v3_ready() { ... }` arm (lines 570-596) contains no occurrence of `MSG_SPHINX`;
   the only occurrence in this hunk is inside the `else` arm (line ~611).
4. **No `SphinxPacket` instantiation in the V3 arm** — confirmed: no
   `build_sphinx_packet`/`SphinxPacket` in the V3 arm; both appear only in the `else` arm.
5. **Correct `V3SessionKeys`/CID/sequence used** — confirmed: `circ.v3_sessions()` (the
   circuit's real, live session vector — `None` path defensively returns `false` rather
   than panicking or falling back to a placeholder), `circ.v3_cid` (the real per-circuit
   V3 CID), `circ.v3_sequence.fetch_add(1, Relaxed)` (the same atomic counter and
   increment pattern the existing outbound V3 forward-data path already uses, confirmed by
   comparing against the pre-existing, unmodified code at `daemon.rs`'s TUN-driven forward
   path, which uses the identical `circ.v3_sequence.fetch_add(1,
   std::sync::atomic::Ordering::Relaxed)` call shape).
6. **Existing health-failure thresholds unchanged** — confirmed by grep: `const
   MAX_MISSED_PINGS: u32 = 3;` (line 470), `let stale = last > 0 && age_ms > 300_000;`
   (line 636), `if missed[idx] >= MAX_MISSED_PINGS {` (line 653) — all present, all outside
   this diff's line range (541-620), all textually identical to the pre-Runtime-3 baseline.
7. **Non-V3 circuits retain the pre-existing compatibility path** — confirmed: the `else`
   arm (lines 597-616) is the original classical-ping code, unchanged in content (only
   re-indented — verified in §2 above by comparing the diff's removed-line set against the
   added `else`-arm content).
8. **No new production logging leakage** — confirmed: zero `eprintln!`/`println!` calls
   anywhere in the `if circ.is_v3_ready() { ... }` arm (lines 570-596) or in the new
   `build_icmp_echo_request` function (`ip_pkt.rs`) — verified by direct reading of both,
   not merely by the completion report's own claim.

All 8 items independently reproduced, not merely re-quoted.

---

## 5. Regression Suites — Re-Run Fresh

Via the established `cargo build --lib` + direct `rustc --extern zero_protocol=<rlib>`
technique (`cargo test` cannot reach any test binary — see §6):

| Suite | File | Result | Target |
|---|---|---|---|
| Runtime-3 | `tests/runtime3_v3_health_monitor_tests.rs` | **10/10 PASS** | — |
| Critical-1 | `tests/sec_downgrade_01_handshake_tests.rs` | **13/13 PASS** | 13/13 ✓ |
| Critical-2 | `tests/sec_downgrade_02_privacy_log_tests.rs` | **10/10 PASS** | 10/10 ✓ |
| C3-1 | `tests/c3_1_l4_retirement_tests.rs` | **9/9 PASS** | 9/9 ✓ |
| C3-2 | `tests/c3_2_mlkem_relay_capability_tests.rs` | **18/18 PASS** | 18/18 ✓ |
| C3-5/6/7 | `tests/c3_5_6_7_v3_eligibility_tests.rs` | **21/21 PASS** | 21/21 ✓ |
| Runtime-2 | `tests/runtime2_transcript_binding_tests.rs` | **10/10 PASS** | 10/10 ✓ |

**All seven suites pass exactly as expected. 91/91 total, zero regressions.**

---

## 6. Build / Test / Clippy Comparison Against Baseline

**`cargo check --lib`:** clean — 55 warnings, 0 errors. Identical to the pre-Runtime-3
baseline (`ip_pkt.rs` is bin-only, not part of this check).

**`cargo check --bin zero`:** unchanged —
```
error[E0599]: no method named `record_handshake_err` found for mutable reference &mut ReputationStore
    --> src/daemon.rs:4271:21
error[E0599]: no method named `record_handshake_err` found for mutable reference &mut ReputationStore
    --> src/daemon.rs:3899:25
error: could not compile `zero_protocol` (bin "zero") due to 2 previous errors; 61 warnings emitted
```
Same 2 pre-existing errors (RUNTIME-1's deliberately-deferred Root Cause 3), same warning
count (61). **No new error, no new warning** from either `daemon.rs`'s substantial edit or
`ip_pkt.rs`'s new function.

**`cargo test --all-targets`:** still cannot complete — aborted by the same 2 pre-existing
`bin "zero"` errors, plus already-documented, unrelated pre-existing breakage
(`zero_protocol_web` crate missing; ZDIL `Drop`-type move errors and a missing
`tier1_len` method in `phase1c_zdil_privacy_tests`/`phase4_transport_bridge_tests`).
Confirmed by grep: **zero mentions of `spawn_health_monitor`, `ip_pkt.rs`, `onion_fwd`, or
`runtime3` anywhere in this failure output** (aside from the already-accounted-for
`record_handshake_err` lines).

**`cargo clippy --all-targets --all-features -- -D warnings`:** `143` (lib) / `72` (lib
test) previous errors — **identical to the RUNTIME-1/Runtime-2/prior-Runtime-3-session
baseline.** `cargo clippy --bin zero -- -D warnings` cannot lint `daemon.rs`, `ip_pkt.rs`,
or `node_loop.rs` at all (the 2 pre-existing compile errors block lint analysis before
reaching any of them) — confirmed zero mentions of any of the three files in that output.

---

## 7. Final Recommendation

# SAFE TO COMMIT

Both source hunks are confined exactly to their declared scope — `daemon.rs`'s single hunk
touches only `spawn_health_monitor`'s ping-send block (nothing else in a ~4,800-line file),
and `ip_pkt.rs`'s single hunk is a pure, additive, mirror-image function with zero deleted
lines. Every one of the 13 explicitly protected areas is confirmed absent from the diff by
direct file-list inspection, not by trusting prior claims. All 8 required behavioral
properties were independently re-derived from the current source, not re-quoted. All 91
tests across 7 suites (Runtime-3's own 10, plus the 6 regression suites the task named)
pass, re-compiled and re-run fresh in this audit. Build and clippy output are byte-for-byte
identical to the established baseline in error/warning count, with zero mentions of any of
the three changed/new files in the residual, pre-existing failure output.

A future Runtime-3 commit should stage only:
- `src/daemon.rs`
- `src/ip_pkt.rs`
- `tests/runtime3_v3_health_monitor_tests.rs`
- `docs/migration/RUNTIME-3_V3_HEALTH_MONITOR_COMPLETION_REPORT.md`

and must **not** include `docs/migration/CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md` or the two
unrelated prior-phase untracked reports (`POST_C3_V3_RUNTIME_CONFORMANCE_AUDIT.md`,
`POST_C3_V3_RUNTIME_REMEDIATION_PLAN.md`), consistent with this engagement's established
per-phase commit discipline.

---

*This audit modified no code, staged nothing, committed nothing, and pushed nothing.*
