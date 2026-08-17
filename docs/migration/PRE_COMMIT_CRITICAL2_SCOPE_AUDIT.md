# Pre-Commit Scope Audit — Critical 2 (Privacy/Log Leakage Remediation)

**Read-only audit. No code modified, nothing committed, nothing pushed while producing
this document.**

Baseline: `3d554e5aa1dfc6e610e0ed674ce59145f464a5ee` ("fix(security): restore build and
block handshake downgrade") — confirmed identical to current `HEAD`
(`git rev-parse HEAD` == the baseline hash). The working tree therefore contains
**only** Critical 2 changes; every diff below is `git diff 3d554e5a...` (equivalently
`git diff HEAD`).

---

## 1. Files changed

| # | File | Status | Hunks |
|---|---|---|---|
| 1 | `.github/workflows/ci.yml` | Modified | 1 |
| 2 | `src/daemon.rs` | Modified | 17 |
| 3 | `src/forwarder.rs` | Modified | 5 |
| 4 | `src/hs_relay.rs` | Modified | 10 |
| 5 | `src/ip_pkt.rs` | Modified | 1 |
| 6 | `src/node_loop.rs` | Modified | 40 |
| 7 | `src/obs.rs` | Modified | 9 |
| 8 | `src/reply.rs` | Modified | 2 |
| 9 | `scripts/check_privacy_log_fields.sh` | Untracked (new) | — |
| 10 | `tests/sec_downgrade_02_privacy_log_tests.rs` | Untracked (new) | — |
| 11 | `docs/migration/CRITICAL_PRIVACY_LOG_REMEDIATION_REPORT.md` | Untracked (new) | — |

Total: **85 hunks** across the 8 modified files (`awk`-counted per-file `@@` headers,
sums exactly to the `diff`'s hunk count).

`git diff --summary` shows zero deletions. `git status --porcelain=2` confirms the
index is unchanged from `HEAD` for every modified file (`.M`, not `M.` or `MM`) —
**nothing is staged**, consistent with the "do not commit" instruction.

## 2. Hunk classifications

Every hunk in every file was read in full (not sampled). All 85 hunks across the 8
modified files fall into exactly two categories:

- **(1) CRITICAL 2 PRIVACY REMEDIATION** — a `println!`/`eprintln!` that formatted a
  peer address, circuit id, destination, sequence number, or payload/key byte was
  either deleted outright or replaced with a call into `src/obs.rs`'s new
  argument-free/closed-enum event API.
- **(3) CRITICAL 2 CI REGRESSION PROTECTION** — `obs.rs`'s new counters/enums/
  Prometheus text and its own test additions exist solely to give the log-removal
  hunks above something safe to call; classified with the CI/test-infra group since
  they carry no independent behavior of their own (see below).

No hunk in any of the 8 files falls into any other category. Per-file detail:

| File | Classification | Evidence |
|---|---|---|
| `.github/workflows/ci.yml` | **(3) CI regression protection** | Single hunk adds one new job, `privacy-log-scan`, calling the new script. No existing job's `run:` line, trigger, or dependency graph was altered. |
| `src/daemon.rs` | **(1) Privacy remediation** | All 17 hunks: removed `println!`/`eprintln!` calls (ICMP circuit-path dump, Sphinx-build hop/key-prefix dump, inbound peer+byte-count trace, TLS-unwrap trace, V3 return-cell seq trace, MAC-search trace, congestion-pong seq) or replaced them with `obs::event_*`/`obs::DiscardReason::*` calls. Every hunk is inside `start_vpn()`'s outbound-send task or inbound-poll task; none touches `build_one_circuit`/`build_one_circuit_tls` (Critical 1's functions — see §4). |
| `src/forwarder.rs` | **(1) Privacy remediation** | All 5 hunks: removed `println!`s naming `e.reply_to`/`dst_sock`/`reply_addr`/real UDP&TCP internet destinations, replaced with `obs::event_backward_relay_reply()` / `obs::event_exit_forward(...)` / `obs::event_transport_send_failed()`. No change to `ExitForwarder`'s actual forwarding logic (the `send_to`/`TcpStream::connect`/`write_all` calls are all byte-identical, only the log lines around them changed). |
| `src/hs_relay.rs` | **(1) Privacy remediation** | All 10 hunks: removed `cid=`/`cookie=`/`from=`/`upstream=`/reply-key-prefix format arguments from `dispatch_hs_message` and `handle_relay_payload`, replaced with `obs::event_*` calls or a plain static string. One hunk narrows a match binding (`Ok((seq, _svc_addr, svc_cid, ...))` → `_svc_cid`) purely because the identifier is no longer read — not a logic change (`seq` and `auth_tag` are still bound and used exactly as before). |
| `src/ip_pkt.rs` | **(1) Privacy remediation** | Single hunk rewrites `log_ip_packet` from a `println!` of `(label, proto, src_ip, dst_ip, len)` to a single `obs::event_ip_hop_packet(IpHopTrafficKind)` call. Function signature (`pub fn log_ip_packet(label: &str, pkt: &[u8])`) is unchanged; all 8 call sites across `daemon.rs`/`node_loop.rs`/`vpn.rs`/`tun.rs` are unmodified and still compile against it. |
| `src/node_loop.rs` | **(1) Privacy remediation** | All 40 hunks: same pattern across every message-type branch (`MSG_HANDSHAKE`/`_WITH_CID`/`_PQ`/`_PQ_AUTH`, `MSG_CELL`, `MSG_RELAY`, `MSG_SPHINX`, `MSG_SPHINX_REPLY`, `MSG_GOSSIP`, unknown-type fallthrough) plus the V3 data-cell path. Two hunks remove now-unused local variables (`t_probe`, `n_scanned`) that existed only to feed a removed `eprintln!` — not new computation. **Explicitly verified absent from every hunk**: the three Critical-1-owned `from`-printing lines inside the `0x31` handler (`"0x31 no certificate loaded..."`, `"0x31 wrong expected_node_id..."`, `"0x31 certificate expired..."`) — `grep` for all three strings against the full diff returns zero matches (§4). |
| `src/obs.rs` | **(3) CI regression protection** (additive infrastructure) | All 9 hunks are pure *additions*: 4 new fields/enums (`HandshakeKind`, `SessionMissKind`, `ExitTrafficKind`, `IpHopTrafficKind`), 9 new `AtomicU64` counter fields + initializers, 9 new `event_*` functions, matching `ObsSnapshot` fields, matching `render_prometheus()` blocks, and 8 new/extended `#[cfg(test)]` functions. No existing field, function signature, or test assertion was deleted or narrowed — `discards_total`/`discards_replay`/`discards_epoch`/`discards_auth`/`discards_malformed`/`backward_relay_replies` and their accessors are byte-for-byte unchanged. |
| `src/reply.rs` | **(1) Privacy remediation** | 2 hunks in `forward()`: removed a `[TRACE][forward]` line that printed `dest` and the first raw payload byte, removed a `[DIAG][forward]` TLS-wrap trace naming `dest`, and replaced a `send error → {dest}: {e}` line with `obs::event_transport_send_failed()`. `send_reply()` (the function immediately below `forward()`) has zero diff — unchanged. |

## 3. Unexpected changes

**None found.** Verified specifically:

- `grep` across the full diff for `SEC-DOWNGRADE-01` and for the three Critical-1
  `0x31`-handler strings (`no certificate loaded`, `wrong expected_node_id`,
  `certificate expired`) → **zero matches**. Critical 1's fix is not touched by any
  hunk.
- `git diff <baseline> --stat -- src/guard.rs src/node_ads.rs` → empty (no Critical 3 /
  V3-runtime-selection files touched).
- `git diff <baseline> --stat -- src/zdil/` → empty (no ZDIL file touched — includes
  `src/zdil/privacy_filter.rs`, which the remediation report's own Step 1 inspected
  but deliberately did not wire in).
- `git diff <baseline> --stat -- src/wire_cell.rs src/crypto.rs src/sphinx.rs src/packet.rs` → empty (no cell geometry or cryptographic primitive touched).
- `git diff <baseline> --stat -- src/transport.rs src/tls_transport.rs src/quic_transport.rs` → empty (no transport redesign).
- `git diff <baseline> --stat -- spec/` → empty (no wire-format/protocol-spec change).
- `git diff <baseline> --stat -- docs/decisions/ document/decisions/` → empty (no ADR).
- `git diff <baseline> --stat -- Cargo.toml Cargo.lock` → empty (no dependency change).
- `git diff <baseline> --stat -- src/observability.rs` → empty (`TelemetryFilter`
  denylist untouched — confirms it was not used as a substitute mechanism, per the
  original task instruction).
- `git diff <baseline> --summary` → no file deletions anywhere.
- `git status --porcelain` lists exactly the 11 files in §1 and nothing else — no
  incidental IDE/build-artifact file, no stray scratch file, is present in the
  tracked/untracked diff.

## 4. Critical 1 non-regression evidence

Four independent checks, not just diff inspection:

1. **String-level**: `grep -c "0x31 no certificate loaded\|0x31 wrong expected_node_id\|0x31 certificate expired\|SEC-DOWNGRADE-01"` against the full Critical-2 diff text → `0`. These lines are not present in any `+`/`-` line of the diff, meaning they are byte-identical to the baseline.
2. **Direct source check**: `grep -n "SEC-DOWNGRADE-01" src/daemon.rs src/node_loop.rs` on the current working tree still finds all 5 original tags (3 in `daemon.rs`'s `build_one_circuit`/`build_one_circuit_tls`, 2 in `node_loop.rs`'s `0x31` handler) — none were removed or renumbered.
3. **Behavioral**: `tests/sec_downgrade_01_handshake_tests.rs` was rebuilt against the library **after** all Critical 2 edits (same rustc-direct-against-rlib method the file itself documents, since `cargo test` cannot build the bin target) and re-run:
   ```
   running 13 tests
   ... (all 13) ... ok
   test result: ok. 13 passed; 0 failed
   ```
   Identical pass count to the last Critical-1-only run. No behavioral drift.
4. **Provenance**: `git log -1 --format='%H %s'` on `HEAD` returns the exact Critical-1
   commit hash and message — it was not amended, reset, or rebased.

## 5. Critical 2 test evidence

`tests/sec_downgrade_02_privacy_log_tests.rs`, compiled directly against the rebuilt
library rlib (`cargo build --lib` → `rustc --test ... --extern zero_protocol=...
--extern tempfile=...`) and executed:

```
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

**CI script verified directly** (not only via the test suite), per this audit's own
instruction:

- **Passes against the real repository**:
  `./scripts/check_privacy_log_fields.sh` → `OK: no forbidden identifier field found
  in src/ production logging.` (exit 0).
- **Fails against a negative fixture**: a temp file containing
  `eprintln!("cid={} from={}", 1u32, peer);` under an isolated temp directory →
  script exits 1, stderr names the offending file and line.
- **Does not flag tests/docs/fixtures unless intentionally designed to**: the CI job
  in `.github/workflows/ci.yml` invokes the script with **no arguments**, so it
  defaults to scanning `src/` only (`SCAN_DIR="${1:-src/}"`) — `tests/`, `docs/`,
  `document/`, `version2/` and the script itself are structurally out of scope for
  every real CI run. The one place the literal pattern *does* appear outside `src/`
  is deliberate: `tests/sec_downgrade_02_privacy_log_tests.rs`'s own fixture-string
  literal (Test 10, used to build the negative fixture) — confirmed via `grep` to be
  the only occurrence in `tests/`, and confirmed structurally unreachable by CI since
  CI never passes `tests/` as the scan target.

## 6. Global build/test/clippy status

Re-verified at audit time, independent of the prior remediation report:

| Check | Result |
|---|---|
| `cargo check --lib` | Clean — no errors. |
| `cargo check` (whole workspace) | `could not compile zero_protocol (bin "zero") due to 6 previous errors` — the same 6 pre-existing R0 blockers as before this task started (`connect_tls_guard`, `transport::self_test` ×2, `record_handshake_err` ×2, one cascading type-annotation error). Identical error set to the one recorded when Critical 2 began. |
| Focused Critical 2 tests (10) | 10/10 passing (§5). |
| Focused Critical 1 tests (13) | 13/13 passing, re-run after this audit's own build (§4.3). |
| `cargo test --all-targets` | Still blocked — same 6 bin errors, plus 22 pre-existing, unrelated `--lib`-test-cfg errors in `onion_fwd.rs`/`onion_bwd.rs`/`zdil/privacy_filter.rs` (already disclosed in the remediation report, §9, as discovered-but-not-fixed). |
| `cargo clippy --all-targets --all-features -- -D warnings` | Still blocked by ~143 pre-existing lint violations across files this task never touched (`packet.rs`, `bridge.rs`, `credentials.rs`, `link_handshake.rs`, `mtu.rs`, `hs_v3.rs`, `proof_of_relay.rs`, `zdil/*.rs`, etc.). Re-confirmed **zero** clippy findings in any of the 7 files this task edited. |

No new error, and no new clippy finding, was introduced anywhere by this task's diff.

---

## 7. Final recommendation

**SAFE TO COMMIT**

All 85 hunks across the 8 modified files, plus the 3 new files, trace cleanly to
exactly two categories: privacy-log remediation (the removal/replacement of
identifier-carrying log statements) and its supporting CI/test infrastructure. No
hunk touches Critical 1's fix, Critical 3 (V3 runtime selection), DHT/guard schema,
ZDIL wiring, transport/wire-format/cryptographic code, or any spec/ADR document. No
file was deleted. `Cargo.lock`/`Cargo.toml` are untouched, so this task raises none of
the "needs an explicit decision" ambiguity the R0-phase audit flagged for that file.
The CI script behaves exactly as designed against both positive and negative cases.

No blocking issue was found.
