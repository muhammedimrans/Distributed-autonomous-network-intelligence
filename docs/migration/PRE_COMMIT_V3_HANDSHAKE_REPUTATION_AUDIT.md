# Pre-Commit Audit — V3 Handshake Reputation Policy & Build Blocker Resolution

**Baseline:** `b2860aa` (`refactor(cleanup): remove dead legacy support modules`)
**Nature:** read-only audit. No code was modified during this audit — all findings below are re-verification of the already-implemented change described in `docs/migration/V3_HANDSHAKE_REPUTATION_POLICY_AND_BUILD_COMPLETION_REPORT.md`.

---

## 1. Diff scope — every hunk, classified

`git diff b2860aa --stat` for tracked files: `src/daemon.rs` (+4/−4), `src/handshake_runtime.rs` (+66/−16), `src/reputation.rs` (+45/−0). Plus two new untracked files: `tests/handshake_reputation_policy_tests.rs`, `docs/migration/V3_HANDSHAKE_REPUTATION_POLICY_AND_BUILD_COMPLETION_REPORT.md`.

| File | Hunk | Classification |
|---|---|---|
| `src/reputation.rs` | New `HandshakeFailureClass` enum (2 variants, doc comments) | **A — handshake failure classification** |
| `src/reputation.rs` | New `record_handshake_err(&mut self, node_id, class)` dispatcher method | **B — reputation dispatch** |
| `src/handshake_runtime.rs` | New `V3HandshakeError` struct + `Display` impl + `transient_err`/`verified_err` helpers | **A — handshake failure classification** |
| `src/handshake_runtime.rs` | Doc-comment update on `client_handshake_v3` | **A** |
| `src/handshake_runtime.rs` | Signature change `Result<V3SessionKeys, String>` → `Result<V3SessionKeys, V3HandshakeError>` | **A** |
| `src/handshake_runtime.rs` | 7 internal error-construction sites rewrapped (`format!(...)` → `transient_err(format!(...))` ×6, `verified_err(format!(...))` ×1) — every message string is byte-identical to before, only the wrapper changed | **A** |
| `src/daemon.rs` | Line 3978: `rep.record_handshake_err(&hop_addr_str)` → `rep.record_handshake_err(&hop_addr_str, e.class)` | **C — daemon integration** |
| `src/daemon.rs` | Line 4351: identical change at the second call site | **C — daemon integration** |
| `tests/handshake_reputation_policy_tests.rs` | New file, 10 tests | **D — tests** |
| `docs/migration/V3_HANDSHAKE_REPUTATION_POLICY_AND_BUILD_COMPLETION_REPORT.md` | New file | **E — documentation** |

**Zero F (unexpected/unrelated) hunks.** Every hunk in every file falls into exactly one of the categories A–E; no hunk touches wire encoding, cryptographic primitives, circuit-selection logic, or any file not listed above. `src/daemon.rs`'s complete diff, confirmed via `git diff b2860aa -- src/daemon.rs | grep -E "^\+|^-"` restricted to added/removed lines, is exactly the two `record_handshake_err` call-site edits — no other line in the file differs.

## 2. Security scope — zero changes confirmed

```
git diff b2860aa --stat -- src/handshake_engine.rs src/crypto.rs src/transcript.rs src/dirauth \
  src/wire_cell.rs src/forwarder.rs src/reply.rs src/sphinx.rs src/mix_local.rs src/zdil \
  src/dht.rs src/hidden_service.rs src/hs_*.rs src/intro_*.rs src/rendezvous*.rs \
  src/pq_kdf.rs src/handshake_codec.rs src/kdf.rs src/node_loop.rs src/config.rs src/directory.rs
```
→ empty output. Confirms zero changes to: ML-KEM-768/X25519 (`crypto.rs`), transcript binding (`transcript.rs`), consensus hash (`dirauth/`), `V3SessionKeys` (defined in `handshake_engine.rs`, untouched), `WireCell` (`wire_cell.rs`), forward onion (`forwarder.rs`), backward onion (`reply.rs`), Sphinx compatibility (`sphinx.rs`, `mix_local.rs`), Runtime-3/4/5 (health monitor / TCP-UDP return / mixing — all live in `daemon.rs`/`node_loop.rs`, and `daemon.rs`'s only diff is the 2 call-site edits confirmed in §1; `node_loop.rs` itself has zero diff), hidden-service protocol (all 11 frozen files), ZDIL, DirAuth, DHT. `require_v3` is implemented across `config.rs`, `daemon.rs`, `directory.rs`, `node_loop.rs` — the first, third, and fourth have zero diff; `daemon.rs`'s only change is the two call-site edits, not its `require_v3` dispatch logic.

## 3. Reputation policy — verified against live source

```
pub const DELTA_CIRCUIT_FAIL: f32 = -10.0;   // pre-existing, unchanged
pub const DELTA_TIMEOUT: f32 = -5.0;          // pre-existing, unchanged
pub fn record_handshake_err(&mut self, node_id: &str, class: HandshakeFailureClass) {
    match class {
        HandshakeFailureClass::Transient => self.record_timeout(node_id),
        HandshakeFailureClass::Verified => self.record_circuit_failure(node_id),
    }
}
```

**No new numeric constant exists anywhere in the diff.** `grep -n "DELTA_" src/reputation.rs` confirms the constant list is unchanged from baseline. `record_handshake_err` is a pure `match`-dispatcher with no `adjust()` call of its own — every score/counter/blacklist effect is 100% inherited from `record_timeout`/`record_circuit_failure`, both pre-existing and both already calling `check_blacklist()` (confirmed at lines 340/358 of the live file). Transient↔timeout(-5) and Verified↔circuit_failure(-10) mappings match the task's required policy exactly.

**Classification boundary matches implementation and tests:** transport/IO (socket send/recv errors, deadline timeout) and malformed-wire (unparseable `WireCell`, unexpected packet type, unparseable `HandshakeMessage`) both map to `Transient`; cryptographic verification (`client_complete`'s `HandshakeError` — auth tag mismatch, decapsulation failure, low-order point, echo mismatch, capability violation) maps to `Verified`. Verified directly against `handshake_runtime.rs`'s 7 rewrapped error sites (§1) and exercised by 3 real-network tests in `handshake_reputation_policy_tests.rs` (§5).

## 4. Error propagation

- **`Display`-compatible messages preserved:** `impl Display for V3HandshakeError { write!(f, "{}", self.message) }` — every `format!("...: {}", e)` call site (in `daemon.rs` and the function's own doc comment) renders byte-identical output to the pre-change `String` return, since `message` is constructed with the exact same `format!(...)` text at every site (§1).
- **Carries classification:** `pub class: HandshakeFailureClass` field, read directly at both `daemon.rs` call sites via `e.class`.
- **No wire behavior altered:** bytes sent (`cell.serialize()`), bytes expected (`CELL_TOTAL_LEN`, `PROTOCOL_VERSION`, `WirePacketType::Created`), and timeout duration are unchanged — only the Rust-internal error type wrapping a failure changed, not any network-observable behavior.
- **No transcript behavior altered:** `client_complete`'s call signature and arguments (`relay_fingerprint`, `relay_static_x25519_pk`, `relay_static_mlkem_ek`, `consensus_hash`) are unchanged; only its `Err` arm's wrapping changed from `format!(...)` to `verified_err(format!(...))`.
- **Fail-closed behavior unaltered:** both `daemon.rs` sites retain `Err(e) => { rep.record_handshake_err(...); return Err(...) }` with no fallback branch; the `"FAIL CLOSED: V3 handshake failure MUST NOT automatically fall back to V2"` comment is untouched (confirmed present, unmodified, in §1's diff).

## 5. Tests — re-run

Recompiled fresh against a newly rebuilt `libzero_protocol.rlib` and run via the established direct-rustc-against-rlib technique:

| Suite | Result |
|---|---|
| `handshake_reputation_policy_tests` (new) | **10/10 pass** |
| Critical-1 (`sec_downgrade_01_handshake_tests`) | 13/13 pass |
| Critical-2 (`sec_downgrade_02_privacy_log_tests`) | 10/10 pass |
| C3-1 (`c3_1_l4_retirement_tests`) | 9/9 pass |
| C3-2 (`c3_2_mlkem_relay_capability_tests`) | 18/18 pass |
| C3-5/6/7 (`c3_5_6_7_v3_eligibility_tests`) | 21/21 pass |
| Runtime-2 (`runtime2_transcript_binding_tests`) | 10/10 pass |
| Runtime-3 (`runtime3_v3_health_monitor_tests`) | 10/10 pass |
| Runtime-4 (`runtime4_general_tcp_udp_return_tests`) | 18/18 pass |
| Runtime-5 (`runtime5_relay_mixing_and_backward_replay_tests`) | 20/20 pass |
| Hidden-Service Security Hardening | 9/9 pass |
| Hidden-Service Master Phase | 15/15 pass |
| **Total** | **163/163 — 153 established + 10 new, zero regressions** |

## 6. Build

| Check | Result | vs. `b2860aa` baseline |
|---|---|---|
| `cargo check --lib` | Clean, 54 warnings | Unchanged |
| `cargo check --bin zero` | **0 errors** — PASSES | Was 2 errors; **now resolved** |
| `cargo test --all-targets` | Fails to build one ZDIL test target (`phase1i_zdil_adversarial_simulation_tests` or `phase1f_zdil_sync_tests`, depending on cargo's parallel build ordering across runs — both independently confirmed broken) | Bin `zero` now compiles clean in this same run (confirmed via log grep: only a warnings line, no error, for `bin "zero"`); the ZDIL failure reached is **confirmed pre-existing**: `git diff b2860aa --stat -- tests/phase1i_zdil_adversarial_simulation_tests.rs tests/phase1f_zdil_sync_tests.rs src/zdil/ src/dirauth/` returns empty — none of these files are touched by this session's diff |
| `cargo clippy --all-targets --all-features -- -D warnings` | Fails: `lib` (143 errors), `lib test` (71 errors) | **Identical counts** to the `b2860aa` baseline recorded in `PRE_COMMIT_FINAL_LEGACY_CLEANUP_AUDIT.md` §5. Grepped for `src/reputation.rs` and the two edited `daemon.rs` line numbers in the clippy output — zero matches in both cases |

Per this task's explicit instruction, no unrelated ZDIL/clippy issue was fixed — all are confirmed pre-existing via diff/grep above.

## 7. Final reachability

```
grep -rn "record_handshake_err" src/ tests/
grep -rn "HandshakeFailureClass" src/ tests/
grep -rn "V3HandshakeError" src/ tests/
```

- **`record_handshake_err`**: exactly one implementation (`src/reputation.rs:395`), exactly two real call sites (`daemon.rs:3978`, `daemon.rs:4351`), both using the correct 2-argument form `(&hop_addr_str, e.class)`. No duplicate, no dead/unreachable implementation. Test-file references are either exercising the real method or (in `runtime2/3/4/5_*.rs` header comments) historical notes about the now-resolved gap.
- **`HandshakeFailureClass`**: single definition (`src/reputation.rs:52`), consumed consistently in `handshake_runtime.rs` (tagging) and `daemon.rs` (reading `e.class`) and exercised in the new test file. No duplicate definition.
- **`V3HandshakeError`**: single definition (`src/handshake_runtime.rs:108`), single `Display` impl, two constructor helpers (`transient_err`/`verified_err`), used consistently as `client_handshake_v3`'s sole error type.
- **No old `String`-only assumptions remain**: every caller of `client_handshake_v3` (`daemon.rs` ×2, `handshake_runtime.rs`'s own internal tests ×2, `runtime2/3/4_*.rs`, and the new test file ×3) uses `.unwrap()`, `.expect()`, `.is_err()`, or reads `.class` directly — none pattern-match or format-compare against a literal `String`, so none were broken by the type change (independently re-confirmed this session, matching the completion report's earlier finding).

---

## FINAL RECOMMENDATION

**SAFE TO COMMIT**

Every hunk in the diff falls cleanly into one of the five expected categories (A–E), with zero unexpected content. Zero changes to any named-critical subsystem (crypto, transcript, wire format, require_v3, circuit selection, Runtime-3/4/5, hidden services, ZDIL, DirAuth, DHT). The reputation policy introduces no invented numeric value — it is a pure dispatcher onto two pre-existing, already-justified sibling events, with blacklist behavior fully inherited. `V3HandshakeError` preserves message text exactly and alters no wire, transcript, or fail-closed behavior. 163/163 tests pass (153 established + 10 new). `cargo check --bin zero` now passes with 0 errors, its primary objective. `cargo test --all-targets` and `cargo clippy --all-targets --all-features -- -D warnings` fail only at confirmed pre-existing, unrelated blockers (ZDIL test-compile breaks, 143+71 pre-existing lint errors) that this session's diff does not touch, per direct `git diff`/grep verification. Reachability search finds exactly one implementation of each new symbol, no duplicates, no dead code, and no remaining `String`-typed assumptions on `client_handshake_v3`'s error.
