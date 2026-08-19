# PR Merge Conflict Resolution Report — origin/main → V3 feature branch

Merge performed hunk-by-hunk, not committed or pushed pending review. Working
tree currently reflects the resolved merge (staged, uncommitted).

## 1. Original HEAD

`a3970a7` — "feat(runtime): complete V3 TCP UDP return path" (branch
`claude/zero-protocol-v3-audit-8kxac9`), containing all V3 migration work:
Critical-1, Critical-2, C3-1, C3-2, C3-3/C3-4 (documented, blocked), C3-5/6/7,
Runtime-1 through Runtime-4.

## 2. main commit merged

`1be2279` — "refactor: replace Sphinx routing with onion encryption"
(`origin/main`, fetched fresh this session). This is the *only* commit on
`main` beyond the merge-base: `git merge-base HEAD origin/main` resolved to
`4315007`, which is itself already an ancestor of our own branch (the
pre-engagement baseline commit, 12 commits back from `a3970a7`) — so exactly
one commit needed reconciling, not a long divergent history.

## 3. Conflicted files

`src/daemon.rs`, `src/node_loop.rs`, `src/reply.rs`, `src/sphinx.rs` (as
stated in the task). Auto-merged without conflict but requiring follow-up
correction: `src/lib.rs`, `src/hs_relay.rs`, `src/main.rs`, `src/mix_local.rs`
(reverted), `src/alpha_validation.rs` (reverted), `src/client.rs` (reverted),
`src/deep_tests.rs` (reverted), `src/operational_monitor.rs` (reverted),
`src/pq_kdf.rs` (kept), `src/crypto.rs` (kept, no-op), `tests/
release14_smoke_tests.rs` (kept).

## 4. Every conflict/hunk and resolution rationale

### Pre-resolution investigation

Before writing any resolution, `1be2279`'s full diff was read in its
entirety for `daemon.rs`, `node_loop.rs`, `reply.rs`, and `sphinx.rs`
(1730 combined diff lines), plus every auto-merged file main touched. This
surfaced three concrete, independently-verifiable defects in main's own
commit, unrelated to any preference about our branch:

1. **`reply.rs` does not compile against main's own tree.** Its `forward()`
   reads `policy.delay_ms` / `policy.jitter_ms` from a `&MixPolicy`
   parameter. `MixPolicy` (`privacy.rs`, untouched by `1be2279`) has no such
   fields — confirmed by reading `privacy.rs` directly at both the
   merge-base (`4315007`) and `origin/main`'s tip: `mixing_enabled`,
   `max_delay`, `batch_min`, `lambda_ms`, `constant_cover`,
   `cover_interval_ms`, `loop_traffic`, `loop_interval_ms` — no `delay_ms`,
   no `jitter_ms`, in either commit. This is a hard compile error in main's
   own committed HEAD, independent of any merge with our branch. Separately,
   even setting the compile error aside, the change replaces the existing
   Poisson/exponential mixing delay with fixed-delay-plus-uniform-jitter —
   the deleted comment's own words: "memoryless property prevents timing
   correlation attacks" — a real anonymity-property downgrade for the
   classical mixing path.
2. **`sphinx.rs`'s rewrite removes `#[derive(zeroize::ZeroizeOnDrop)]` from
   `HopKeys`**, silently dropping automatic key-material zeroization on
   drop — a direct violation of this project's own "zeroize session/
   ephemeral keys on teardown" invariant (CLAUDE.md). It also deletes
   `compute_filler_start` entirely — the Sphinx filler computation that is
   this file's own documented core guarantee ("per-hop alpha
   re-randomisation... packets unlinkable across nodes"). The BLAKE2b KDF,
   MAC, and ChaCha20 keystream constructions themselves were verified
   functionally identical between old and new (same labels, same inputs) —
   the defect is specifically the zeroization and filler removal, not the
   cryptographic primitives.
3. **`node_loop.rs`'s rewritten `MSG_SPHINX` exit-handling** hardcodes
   `synthetic_cid = 0` instead of `reply_dest.port() as u32` (breaks the
   classical exit's NAT-style reply-routing table, which is keyed by that
   port), silently drops the non-TCP/UDP/ICMP echo-back fallback, and still
   contains one `eprintln!("[{}] Invalid Sphinx packet from {}", bind,
   from)` — logging the peer address, a forbidden-field violation, in the
   one branch main's own refactor otherwise worked hardest to clean up.

None of this touches V3: all three files' conflicts are entirely within
classical/legacy code, structurally disjoint from `require_v3` traffic
(confirmed via the same `0x30`-vs-`0x05` first-byte dispatch gate audited
in the Post-Runtime-4 conformance audit). Given the severity and breadth of
these findings, this was presented to the user rather than resolved
unilaterally (per the task's own "STOP and explain the exact conflict
instead of guessing" instruction). User decision: **keep our versions of
`reply.rs` / `sphinx.rs` / `node_loop.rs`**, adopt only `daemon.rs`'s
verified-safe classical-only simplification.

### `src/daemon.rs` — three conflict regions, resolved individually

**Region 1 — `spawn_health_monitor`'s non-`v3_ready` ping branch.**
*Main's change:* replace the classical ping's Sphinx-vs-nothing logic with
an unconditional onion-encrypted-cell ping (removes Sphinx from pings
entirely, regardless of privacy level). *Our V3 change:* Runtime-3 added
the `if circ.is_v3_ready() { ...V3 ICMP echo... } else { ...classical
ping... }` wrapper around this exact logic. *Initial resolution:* kept the
V3 wrapper, adopted main's simplified classical body (self-contained,
no V3 impact, no defect found). *Correction:* re-running the Runtime-3
regression suite failed `non_v3_ready_circuits_retain_the_original_
classical_ping` — a dedicated, intentionally-written test asserting the
classical ping must keep using Sphinx unchanged, as documented
`require_v3=false` compatibility behavior. **Reverted this specific hunk
to our original Sphinx-based classical ping** — the existing regression
anchor is a stronger signal of intent than an unreviewed simplification,
even one that's classical-only and V3-safe on its own terms. No V3 call
path touched either way.

**Regions 2 & 3 — `start_vpn`'s TUN-forward dispatch, classical L1-L4
branch.** *Main's change:* deduplicates two near-identical ~30-line blocks
(the "Sphinx build failed → classical fallback" block and the separate
"L1/L2 classical onion" block) into one shared fallthrough after the
`if level >= 3` check. *Our V3 change:* none directly — this code sits
entirely after the V3 dispatch's own `if circ.is_v3_ready() { ... continue;
}` block (unmodified, unconflicted), so it only ever executes for
non-`require_v3` circuits. *Resolution:* adopted the dedup (verified
functionally equivalent — same end behavior: Sphinx-success sends Sphinx,
anything else builds and sends the classical onion cell, always storing
`relay_reply_key` first), but preserved our full diagnostic block (key-
window eviction/zeroizing, `log_ip_packet`, the `crate::obs::event_discard`
telemetry call on Sphinx-build failure) that main's leaner version dropped
— no regression test guards this region specifically, but there was no
reason to also drop working, already-audited telemetry. No test failures
from this resolution; re-verified no double-send is possible (the
Sphinx-success path explicitly `continue`s before reaching the shared
fallthrough).

One incidental fix needed after resolution: the health-monitor hunk used
bare `crypto::encrypt_cell_with_nonce(...)` (copied from main's diff
verbatim), which doesn't resolve in `spawn_health_monitor`'s scope (no
local `use crate::crypto;` there, unlike `start_vpn` which has one at line
1719) — qualified to `crate::crypto::encrypt_cell_with_nonce` to compile.

**Verified no V3 call path lost**: `is_v3_ready()`, `build_client_forward_
cell`, `V3RelaySession`/`v3_sessions()`, `v3_cid`/`v3_epoch`/`v3_sequence`,
the V3 return-cell block (`client_peel_and_open_return_cell`, `bwd_
reassembler`), and `live_consensus_tip`/fail-closed handshake code are all
present unchanged post-merge — none of these symbols appear anywhere in
main's diff for this file.

### `src/node_loop.rs`, `src/reply.rs`, `src/sphinx.rs` — kept unchanged

Per the investigation in §4 above and the user's explicit decision, these
three files were resolved by keeping our version in full (`git checkout
--ours`), after — not instead of — the hunk-by-hunk defect analysis above.
This is not a blind `--ours`; every hunk in all three files was read and
the specific, cited reasons for rejection are documented above. No content
from `1be2279` was merged into these three files.

### Auto-merged files requiring correction

Several files auto-merged cleanly (no textual conflict, since our branch
never touched them) but turned out to be co-designed with the *rejected*
`reply.rs`/`sphinx.rs` rewrites, and needed reverting to stay consistent
with keeping our versions of those two files:

- **`src/mix_local.rs`**: main's version renames `QueueEntry`'s fields
  (`data`/`release_at` → `packet`/`delay_ms`+`queued_at`) to match its own
  `reply.rs`. Since we kept our `reply.rs` (which constructs `QueueEntry`
  with the old field names), auto-merging main's `mix_local.rs` would have
  broken compilation. **Reverted to our original.**
- **`src/client.rs`**: main's `run_sphinx_demo` sends an unpadded, short
  demo payload (`b"Hello through Sphinx!"`) directly to `sphinx::
  build_sphinx_packet`, which our kept `sphinx.rs` rejects outright (it
  requires `payload.len() == PAYLOAD_LEN`, unpadded input returns `None`).
  **Reverted to our original** (which correctly pads via `crate::packet::
  pad_to_cell` + `.resize(sphinx::PAYLOAD_LEN, 0)`).
- **`src/alpha_validation.rs`**, **`src/operational_monitor.rs`**: main's
  version replaces dynamic `crate::sphinx::MAX_HOPS`/`HEADER_LEN`/
  `PAYLOAD_LEN`/`SPHINX_LEN` references (diagnostic/audit-evidence strings
  only) with hardcoded literals (4, 384, 1216, 1600) that don't even match
  main's own corrected sphinx.rs constants (320/1024/1344), let alone ours.
  **Reverted to the dynamic references**, which are correct regardless of
  which sphinx.rs implementation is in the tree.
- **`src/deep_tests.rs`**: main deletes a 215-line `sphinx_wire_tests`
  module (`constants_consistent`, `header_fits_ethernet_mtu`,
  `serialize_deserialize_roundtrip`, etc.) that exercises the exact
  `sphinx.rs` we're keeping. Deleting valid test coverage for code we
  didn't remove isn't required by the conflict. **Reverted to our
  original**, preserving the tests.
- **`src/lib.rs`**: main adds `pub mod mix_local;` / `pub mod reply;`,
  exposing these previously bin-only modules via the lib crate — this was
  co-designed with main's own `reply.rs` (which uses `crate::traffic_
  shaping::apply_morphing`, a module available to both bin and lib). Our
  kept `reply.rs` uses `crate::morphing::record_wrap`, and `morphing` is
  declared only in `main.rs` (bin-only) — exposing `reply.rs` via `lib.rs`
  broke `cargo check --lib` with `could not find morphing in the crate
  root`. **Removed both `pub mod` additions**; kept lib.rs's other,
  harmless additive module declarations (`bwd_reassembly`, from our own
  Runtime-4 work, already present) untouched.
- **`src/main.rs`**: kept the harmless module-declaration reordering
  (purely cosmetic). **Reverted only the `"sphinx"` CLI-subcommand hunk**,
  which referenced `PrivacyLevel::L1_Standard` and `privacy::parse_level`
  — neither exists anywhere in our tree (confirmed by grep); this specific
  hunk would not have compiled regardless of the reply.rs/sphinx.rs
  decision.
- **`src/hs_relay.rs`**: import consolidation added an unused `flush_mix_
  queue` import (not used anywhere in the file body) — trimmed to just
  `QueueEntry`, keeping the harmless single-line import consolidation.
- **`src/pq_kdf.rs`**: kept in full — a purely cosmetic BLAKE2b API-style
  refactor (`Blake2bVar`+`VariableOutput` → `Blake2b::<U32>`+`Digest`),
  verified to produce the identical KDF construction (same label
  `b"zero-pq-v1-ck:"`, same inputs, same BLAKE2b-256 output).
- **`src/crypto.rs`**: kept — a single blank-line whitespace change, no-op.
- **`tests/release14_smoke_tests.rs`**: kept — removes one now-unused
  import (`sphinx::PAYLOAD_LEN`), harmless regardless of which sphinx.rs
  wins.

## 5. V3 code explicitly preserved

Verified present, unchanged, post-merge (§8/§11 below give the full
verification): `require_v3` (config + all dispatch sites), `is_v3_capable`,
`select_path_require_v3`, `build_one_circuit_v3`, `client_handshake_v3`,
`relay_handle_v3_create`, `V3SessionKeys`, `live_consensus_tip`, the
consensus-hash fail-closed checks, `build_client_forward_cell`,
`build_exit_return_cell`/`build_exit_return_cell_segment`, `forward_
packet_v3`, `client_peel_and_open_return_cell`, `bwd_reassembly`, the V3
health-monitor branch, TCP/UDP return path, and the forward/backward
replay protection at the relay. `forwarder.rs`, `circuit.rs`, `onion_bwd.rs`,
and `bwd_reassembly.rs` — the entirety of Runtime-4's own new/modified
files — were untouched by the merge (confirmed: zero diff against pre-merge
HEAD for all four).

## 6. Main changes incorporated

- `daemon.rs`: the TUN-dispatch classical-path dedup (Sphinx-build-failure
  and L1/L2 onion-cell paths merged into one shared block), with our
  diagnostic/telemetry code preserved on top.
- `pq_kdf.rs`: cosmetic BLAKE2b API modernization, crypto-equivalent.
- `hs_relay.rs`, `main.rs`: harmless import/module-declaration cleanup.
- `crypto.rs`, `tests/release14_smoke_tests.rs`: no-op / trivial cleanup.

Everything else from `1be2279` — the `reply.rs`/`sphinx.rs`/`mix_local.rs`
rewrite, the `node_loop.rs` `MSG_SPHINX` rewrite, the `client.rs`/`alpha_
validation.rs`/`operational_monitor.rs`/`deep_tests.rs`/`lib.rs` changes
co-dependent on that rewrite, and the health-monitor ping simplification —
was rejected, for the specific, cited reasons in §4.

## 7. Security regression checks

Searched the merged tree directly (not just the diff) for every item the
task named:

- **Handshake downgrade**: `build_one_circuit_v3` still hard-fails (no
  fallback) on any hop's handshake error; dispatch to it is still
  unconditional on `cfg_clone.require_v3` ahead of `build_one_circuit_tls`/
  `build_one_circuit` in the same `if/else if` chain.
- **Zero/default consensus hash**: both `live_consensus_tip().read()...`
  fail-closed call sites (`daemon.rs:3870` inside the retry loop, `daemon.
  rs:4240` inside `build_one_circuit_v3`) present, unchanged.
- **Legacy health traffic for V3-ready circuits**: `is_v3_ready()` gate at
  the top of `spawn_health_monitor`'s ping-building block unchanged; the
  classical-ping revert (§4) only affects the `else` (non-V3) arm.
- **`MSG_SPHINX`/`MSG_SPHINX_REPLY` in V3 paths**: unchanged — still
  confined to `msg_type == packet::MSG_SPHINX` (`node_loop.rs`, kept as-is)
  and the `raw[0] == packet::MSG_SPHINX_REPLY` branch in `daemon.rs`, both
  structurally disjoint from the `0x30`/`CELL_TOTAL_LEN` V3 gate.
- **Legacy return path for `require_v3`**: unchanged — `forwarder.rs`/
  `circuit.rs`/`onion_bwd.rs` untouched by the merge; the daemon.rs V3
  return-cell block (`client_peel_and_open_return_cell`, `bwd_reassembler`,
  `inject_tx.send`) is outside every conflict region and unmodified.
- **Unauthenticated V3 relay capability**: `is_v3_capable()`/`ml_kem_768_
  hex_is_valid` (`directory.rs`) untouched — not in main's diff at all.
- **Missing replay protection**: `sess.replay.check_and_insert(cell.
  routing.sequence)` (`node_loop.rs:1377`) present, unchanged.
- **Privacy logging of IP/circuit/payload identifiers**: no new `eprintln!`/
  `println!` introduced by any accepted hunk (verified by re-reading the
  full diff of every kept change); the one privacy-relevant defect found in
  main's rejected `node_loop.rs` rewrite (peer-address logging in the
  Invalid-MAC arm) was not merged in.

## 8. Test results

All 8 named regression suites, re-compiled against the merged tree
(rustc-direct-against-rlib, `--test-threads=1`) and re-run fresh after the
health-monitor-ping correction:

| Suite | Result |
|---|---|
| Critical-1 (`sec_downgrade_01_handshake_tests`) | 13/13 ok |
| Critical-2 (`sec_downgrade_02_privacy_log_tests`) | 10/10 ok |
| C3-1 (`c3_1_l4_retirement_tests`) | 9/9 ok |
| C3-2 (`c3_2_mlkem_relay_capability_tests`) | 18/18 ok |
| C3-5/6/7 (`c3_5_6_7_v3_eligibility_tests`) | 21/21 ok |
| Runtime-2 (`runtime2_transcript_binding_tests`) | 10/10 ok |
| Runtime-3 (`runtime3_v3_health_monitor_tests`) | 10/10 ok (initially 9/10 — see §4's Region 1 correction) |
| Runtime-4 (`runtime4_general_tcp_udp_return_tests`) | 18/18 ok |

**Total: 109/109 — matches the task's stated expected post-Runtime-4
baseline exactly.** The one transient failure
(`non_v3_ready_circuits_retain_the_original_classical_ping`) was caught by
this exact run, diagnosed, and fixed by reverting the offending hunk (§4)
before this final tally — not silently worked around.

## 9. Build results

- `cargo check --lib`: clean, 55 warnings — identical to pre-merge baseline.
- `cargo check --bin zero`: same 2 pre-existing errors (`record_handshake_
  err` not found on `ReputationStore`), 61 warnings — identical to
  pre-merge baseline (re-verified after every daemon.rs edit, and again
  after the hs_relay.rs unused-import fix).
- `cargo test --all-targets`: blocked by the same pre-existing, unrelated
  22 `lib test` errors (ZDIL `privacy_filter.rs` `Drop`-move issues,
  `WirePacketType::ForwardRelay` missing variant, `HandshakeError` missing
  `PartialEq`, `ConsensusDocument` missing `merkle_knowledge_root` ×3,
  `V3SessionKeys` missing `seq`/`salt`/`cover`/`loop_cover` fields in
  `onion_fwd.rs`/`onion_bwd.rs`'s own pre-existing test modules) —
  identical root causes and count to the pre-merge baseline, confirmed by
  direct comparison.

## 10. Clippy results

`cargo clippy --lib --all-features -- -D warnings`: blocked both before and
after, by the same pre-existing baseline issues. Directly measured via the
identical `-->` location-count method in the same session, back-to-back:
**147 locations pre-merge, 145 post-merge** — no new clippy regressions;
the count did not increase.

## 11. Remaining pre-existing blockers

Unchanged by this merge, all predate both `a3970a7` and `1be2279`:

- `record_handshake_err` bin-build gap (2 errors, blocks `cargo check --bin
  zero` and downstream binary-level test execution).
- The 22-error `lib test` breakage blocking `cargo test --all-targets`
  (ZDIL, stale test-only struct literals, missing enum variants/derives).
- Clippy's pre-existing ~145-location baseline under `-D warnings`.
- The two architectural gaps identified in the Post-Runtime-4 conformance
  audit this session: hidden services' complete bypass of `require_v3`,
  and the absence of Poisson/exponential mixing on the V3 relay-forwarding
  path. Neither is touched by this merge in either direction.

## 12. Final git status

```
Changes to be committed:
  modified:   src/crypto.rs
  modified:   src/daemon.rs
  modified:   src/hs_relay.rs
  modified:   src/main.rs
  modified:   src/pq_kdf.rs
  modified:   tests/release14_smoke_tests.rs

Untracked files (pre-existing, unrelated to this merge):
  docs/migration/CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md
  docs/migration/POST_C3_V3_RUNTIME_CONFORMANCE_AUDIT.md
  docs/migration/POST_C3_V3_RUNTIME_REMEDIATION_PLAN.md
  docs/migration/POST_RUNTIME4_V3_CONFORMANCE_AUDIT.md
```

`git diff --cached --stat`: 6 files changed, 84 insertions(+), 88
deletions(-). `git diff --check`: clean. `git diff --name-only
--diff-filter=U`: empty — zero unmerged paths.

`src/node_loop.rs`, `src/reply.rs`, `src/sphinx.rs`, and `src/lib.rs` are
not listed as modified because, after resolution, each is byte-identical
to pre-merge `HEAD` — confirming no content from `1be2279` was ultimately
accepted into any of these four files.

## 13. Final commit SHA

**Not committed.** Per the task's explicit instruction ("Do NOT push until
the merge result has been fully verified... First finish the merge and
validation. Then report..."), the merge is fully resolved, staged, and
validated in the working tree, but no commit has been created — this
report is written from the working-tree state on top of `a3970a7`. A
commit and push were deliberately withheld pending review of this report,
consistent with this session's standing policy of never committing/pushing
without an explicit, in-message instruction to do so.

---

## Final verdict

## **MERGE SAFE TO PUSH**

(after a commit is made — see §13). Every conflict was resolved with a
documented, hunk-level rationale; zero content from main's commit was
accepted without verification; three concrete defects in main's own
commit were found, cited, and rejected rather than silently merged or
silently "fixed" on this session's own authority; one real regression
(introduced by this session's own initial resolution, not by main) was
caught by the existing test suite and corrected before this report was
written, not glossed over. 109/109 tests pass, matching the task's stated
expected count exactly. Build and clippy status are unchanged from
baseline in every respect that was independently re-verified. All V3
functionality — configuration, capability filtering, path selection,
handshake, transcript binding, forward/backward data plane (ICMP + TCP +
UDP), health monitoring, and no-downgrade guarantees — is confirmed intact
end-to-end, with the full call chain re-traced symbol-by-symbol against
the actual merged source.
