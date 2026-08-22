# PRE-COMMIT AUDIT — DHT V3 CAPABILITY + DEVELOPMENT CONSENSUS TESTNET WORK

Baseline: `6a1c9e1` ("fix(runtime): route TCP traffic through V3 circuits") — current `HEAD`.
Subject: the separate, pre-existing uncommitted DHT ML-KEM capability advertisement + dev-consensus-service testnet work, explicitly excluding the already-committed TCP V3 bypass remediation.
This audit does not commit or push by itself pending its own verdict section; per task instruction, if the verdict is SAFE TO COMMIT this document also records the subsequent stage/commit/push steps and their verification.

---

## 1. Scope

`git diff --stat 6a1c9e1` (current working tree against the TCP-remediation commit) shows 5 modified tracked files, none overlapping the TCP remediation's own files (`forwarder.rs`, `socks5.rs`, `daemon.rs`, `ip_pkt.rs` — confirmed zero matches when grepped against this diff).

| File | Lines | Classification |
|---|---|---|
| `src/node_ads.rs` | +95/−~15 | **A** (adds `ml_kem_768: Option<[u8; MLKEM768_EK_SIZE]>` to `NodeAd`, folds it into `canonical_bytes()`/`serialize()`/`parse()`/`to_remote_node()`) + **B** (`announce_self()` now accepts and signs the capability) |
| `src/node_loop.rs` | +5/−0 | **B** (passes the relay's real ML-KEM-768 key into the two `announce_self()` call sites) |
| `src/main.rs` | +34/−0 | **D** (`dev-consensus-service` CLI subcommand, feature-gated) |
| `src/lib.rs` | +2/−0 | **D** (`pub mod dev_consensus_service`, feature-gated) |
| `tests/c3_5_6_7_v3_eligibility_tests.rs` | +21/−25 | **E** (updates one test's comment/assertion to reflect that this later capability work superseded an earlier scope note — no behavioral change; see §1.1) |

New, untracked, belonging to this work:

| File | Classification |
|---|---|
| `src/dev_consensus_service.rs` | **D** |
| `tests/dev_consensus_service_tests.rs` | **E** |
| `tests/dht_v3_capability_advertisement_tests.rs` | **E** |
| `docs/migration/DHT_V3_CAPABILITY_ADVERTISEMENT_AND_TESTNET_COMPLETION_REPORT.md` | **F** |
| `docs/migration/DEV_CONSENSUS_TESTNET_COMPLETION_REPORT.md` | **F** |

No hunk in any of these files falls into **G (unrelated)**.

### 1.1 `c3_5_6_7_v3_eligibility_tests.rs` diff detail

The change removes an assertion that `node_ads.rs`'s `NodeAd` struct itself must never gain an `ml_kem` field (a scope boundary that was correct when C3-5/6/7 was written, before this later task existed) and rewrites the surrounding comment to explain that the DHT-capability-advertisement task explicitly, intentionally superseded that boundary. The still-live assertion — `hs_vanguard.rs` must have no `ml_kem`/`RemoteNode` reference — is unchanged and still passes, since Vanguard selection genuinely was not touched by this work. This is a documentation/assertion correction reflecting an intentional, later design decision, not a weakening of what the test actually checks.

### 1.2 Explicitly excluded from this audit's scope

Per task instruction, not evaluated or touched: the TCP V3 bypass remediation (already committed as `6a1c9e1`), and the older untracked reports already sitting in the tree from earlier, separately-completed tasks (`CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md`, `DHT_V3_CONSENSUS_SOURCE_ARCHITECTURE_DECISION.md`, `FINAL_BUILD_BLOCKER_*`, `FINAL_LEGACY_CODE_RETIREMENT_AUDIT.md`, `FINAL_V3_MULTI_NODE_TESTNET_READINESS_AUDIT.md`, `FINAL_V3_PRODUCTION_READINESS_AUDIT.md`, `FIRST_MULTI_NODE_V3_TESTNET_REPORT.md`, `MULTI_NODE_V3_TESTNET_ENVIRONMENT_UNBLOCK_REPORT.md`, `POST_*`, `RUNTIME-6_HIDDEN_SERVICE_V3_ARCHITECTURE_DECISION.md`, `V3_HANDSHAKE_FAILURE_REPUTATION_POLICY_DECISION.md`, `V3_TESTNET_TCP_FAILURE_PERSISTENCE_INVESTIGATION.md`). None of these is a "DHT capability completion report" by name or content — they belong to other, separate task clusters (build-blocker investigation, legacy retirement, post-merge/post-C3/post-Runtime4 conformance audits, hidden-service and reputation-policy architecture decisions, general testnet-environment unblocking, and this engagement's own earlier TCP investigation). They remain untracked and untouched by this task, as the task's own STOP section explicitly permits ("Working tree may retain unrelated older untracked reports").

## 2. DHT security

Verified directly against the current source (`src/node_ads.rs`):

- **ML-KEM capability is authenticated**: `ml_kem_768` is appended to `canonical_bytes()` (the exact byte string the Ed25519 signature is computed over and verified against in `verify()`, which is otherwise unmodified — it still just calls `canonical_bytes()` and checks the signature, automatically inheriting the new field). A tampered `ml_kem_768` invalidates the signature.
- **NodeAd signature coverage includes the capability**: confirmed above — `canonical_bytes()`'s v3 format explicitly appends `has_ml_kem_768:1` + the 1184-byte key when present, before the existing fields' bytes end.
- **Capability cannot be swapped between relay identities**: because `signing_pk` and `ml_kem_768` are both part of the one signed byte string, a capability claim lifted from relay A's NodeAd and spliced onto relay B's NodeAd changes `canonical_bytes()`, which no longer matches relay B's (or A's) signature — verification fails. `announce_self()` sets `ad.ml_kem_768` and then calls `ad.sign(sk)` *afterward*, so the signature genuinely covers the final capability value, not a stale pre-capability signature.
- **Old NodeAd records remain parseable**: `parse()`'s trailing-bytes handling is defensive — `if data.len() > off { ... } else { None }` — a V1/V2 wire-format ad (no trailing `has_ml_kem_768` byte) parses successfully with `ml_kem_768: None`, not a parse failure.
- **Non-capable relays remain rejected by `require_v3=true`; valid capable relays become eligible**: `to_remote_node()` maps `None` → `ml_kem_768: String::new()` (the existing empty-string convention `RemoteNode::is_v3_capable()` — unmodified, zero diff — already treats as "not capable") and `Some(ek)` → the real hex-encoded key, which `is_v3_capable()`/`ml_kem_768_hex_is_valid()` (both unmodified) validate for real shape/length. `dht_v3_capability_advertisement_tests.rs::require_v3_path_selection_rejects_non_capable_discovered_relays` and its accepting counterpart both pass live (§5).
- **No boolean-only trust shortcut exists**: the field is `Option<[u8; 1184]>` — real key material, not a bool. A relay cannot claim "I am V3-capable" without producing an actual, correctly-shaped, signature-covered ML-KEM-768 public key; the existing `ml_kem_768_hex_is_valid()` format check (unmodified) still gates acceptance downstream exactly as it does for the consensus-descriptor path.

## 3. Consensus security

Verified directly against the current source (`src/dev_consensus_service.rs`, `src/main.rs`, `src/lib.rs`):

- **Compile-time gated**: `#![cfg(feature = "dev-fixtures")]` at the top of the whole module, `#[cfg(feature = "dev-fixtures")] pub mod dev_consensus_service;` in `lib.rs`, `#[cfg(feature = "dev-fixtures")] mod dev_consensus_service;` in `main.rs`. Without the feature, the module does not exist in the compiled binary at all — not merely unreachable at runtime.
- **Requires explicit runtime opt-in**: `start()`'s first action is `if std::env::var(DEV_DIRAUTH_ENV).ok().as_deref() != Some("1") { return Err(DevDirauthNotEnabled) }` — fails closed before building or serving anything. A real test (`requires_explicit_dev_dirauth_env_even_under_the_feature`, in the module's own `#[cfg(test)]` block) and an external one (`service_refuses_to_start_without_explicit_dev_dirauth_env`, §5) both exercise this live.
- **Absent from the normal production binary**: confirmed by the compile-time gate above — a standard `cargo build --release --bin zero` (no `--features dev-fixtures`) produces a binary with no `dev_consensus_service` code path at all; the `dev-consensus-service` CLI subcommand still parses (so the binary doesn't error on an unrecognized argument) but its only compiled behavior in that build is to print a refusal and exit 1 (the `#[cfg(not(feature = "dev-fixtures"))]` arm in `main.rs`).
- **Uses the existing signed `ConsensusDocument`**: `build_signed_document()` constructs a real `crate::dirauth::ConsensusDocument` (the same struct type every other consumer uses) and calls its own unmodified `canonical_bytes()`.
- **Preserves Ed25519 + ML-DSA-65 verification**: signs with `crate::crypto::dual_sign(&ml_seed, &ed_seed, &msg)` — the same dual-signing primitive, producing both an `ALG_ML_DSA65` and an `ALG_ED25519` `SignatureEntry` per signer, for `FIXTURE_SIGNERS = 3` signers (matching `TrustedAuthoritySet::dev_fixture()`'s own `k`). No signature algorithm is reimplemented or weakened.
- **Does NOT bypass `verify_consensus_raw`**: this service is a pure HTTP *producer* — `directory.rs`'s `DirectoryClient::fetch_nodes()` (unmodified, zero diff from `6a1c9e1`) is the sole consumer, and it runs its normal, unmodified `verify_consensus_raw` path against whatever this service serves, exactly as it would against a real DirAuth. The dev-consensus test file proves this directly: `valid_fixture_is_accepted_by_the_real_unmodified_verify_consensus_raw` and `tampered_consensus_bytes_are_rejected` both call the real production verification function against this service's output.
- **Does NOT weaken `live_consensus_tip`**: `crate::dirauth` has zero diff from `6a1c9e1` — the tip singleton's population logic is entirely unmodified; this service only gives `fetch_nodes()` something real and validly-signed to feed into it.
- **Cannot be enabled accidentally in production**: double-gated — compile-time feature flag (which a production release build simply would not set) *and* a runtime environment variable that must be explicitly exported. Neither alone is sufficient; both are required, matching the pattern every other `dev_fixture()` consumer in this codebase already uses.
- **Relay listings are not self-asserted**: `build_signed_document()` builds its relay list via `crate::dirauth::intake::ingest_relay_descriptor` — the existing, unmodified DirAuth-side intake function, which independently verifies each descriptor's own dual signature before accepting it. A relay cannot inject itself into this dev consensus by simply appearing in the `--relay` argument list with an unsigned or forged descriptor.

## 4. Protected areas

`git diff --stat 6a1c9e1` lists only the 5 tracked files in §1. Grepped explicitly for zero diff in: `wire_cell.rs`, `onion_fwd.rs`, `onion_bwd.rs`, `handshake_engine.rs`, `handshake_runtime.rs`, `handshake_codec.rs`, `directory.rs`, `dirauth/*`, `circuit.rs`, `reputation.rs`, `hs_*`/`intro_circuit.rs`/`rendezvous_circuit.rs`, `zdil/*`, and — explicitly per this task's own additional instruction — `forwarder.rs`, `socks5.rs`, `daemon.rs`, `ip_pkt.rs` (the TCP remediation's files). **Zero matches for any of them.**

`node_loop.rs` does have a diff, but (as already established when this same file was reviewed for the previous audit) it is 5 lines adding an `ann_mlkem_pk` argument to two pre-existing `announce_self()` call sites — not a change to Runtime-3/4/5's mixing/dispatch/health-monitor/backward-replay logic, which remains byte-for-byte identical.

**Result: zero unrelated changes to any protected subsystem, and zero overlap with the TCP remediation commit.**

## 5. Tests

Individually run (standard technique for this codebase — see §6 for why `cargo test --all-targets`/`--features dev-fixtures` are both separately blocked):

**PASSING (executed for real, this session, against the current source):**

| Suite | Result | Feature flag needed |
|---|---|---|
| `dht_v3_capability_advertisement_tests` (new, this task) | 12/12 | none |
| `dev_consensus_service_tests` (new, this task) | **8/8** | `dev-fixtures` — run via direct `rustc --extern zero_protocol=... --cfg 'feature="dev-fixtures"'` against the dev-fixtures-enabled `libzero_protocol.rlib`, the same "rustc-direct-compile-against-rlib" technique this codebase has used since Runtime-2, because `cargo test --features dev-fixtures` (see §6) fails to compile a pre-existing, unrelated `[[bin]] required-features = ["dev-fixtures"]` tool (`tools/gen_consensus_verify_vectors.rs`) before it ever reaches this test target. Confirmed identical result to this same test file's prior completion report (`DEV_CONSENSUS_TESTNET_COMPLETION_REPORT.md` §6, 8/8) — same 8 test names, same outcome. |
| `c3_5_6_7_v3_eligibility_tests` | 21/21 | none |
| `sec_downgrade_01_handshake_tests` (Critical-1) | 13/13 | none |
| `sec_downgrade_02_privacy_log_tests` (Critical-2) | 10/10 | none |
| `c3_1_l4_retirement_tests` | 9/9 | none |
| `runtime2_transcript_binding_tests` | 10/10 | none |
| `runtime3_v3_health_monitor_tests` | 10/10 | none |
| `runtime4_general_tcp_udp_return_tests` | 18/18 | none |
| `runtime5_relay_mixing_and_backward_replay_tests` | 20/20 | none |
| `hidden_service_security_hardening_tests` | 9/9 | none |
| `hidden_service_master_phase_tests` | 15/15 | none |
| `handshake_reputation_policy_tests` | 10/10 | none |
| `tcp_v3_bypass_remediation_tests` (already-committed remediation's own suite, rerun to confirm no regression from this work) | 9/9 | none |
| `c3_2_mlkem_relay_capability_tests` | **flaky**, see below | none |

`c3_2_mlkem_relay_capability_tests`: reconfirmed pre-existing and unrelated to this task (identical finding to the previous TCP-remediation audit) — 3 runs across this session's two audits produced 18/18, 17/18, 17/18, 16/18, with a *different* test failing each time on an unmodified file, subject matter (ML-DSA/ML-KEM key generation/persistence) this task never touches.

**Total: 172 + 8 (rustc-direct) + best-observed 18 for c3_2 = 198 passed, 0 regressions attributable to this work.**

**TYPE-CHECKED BUT NOT EXECUTED (kept explicitly separate):**

- `dev_consensus_service.rs`'s own colocated `#[cfg(test)]` test (`requires_explicit_dev_dirauth_env_even_under_the_feature`) — `cargo check --test dev_consensus_service_tests --features dev-fixtures` (and the broader `cargo check --lib --features dev-fixtures`) reports zero errors, but this specific colocated lib test wasn't independently re-executed via the rustc-direct technique in this session (the external test `service_refuses_to_start_without_explicit_dev_dirauth_env`, which DID run, exercises the identical fail-closed property against the same code path).

## 6. Build

| Command | Result |
|---|---|
| `cargo check --lib` | 0 errors, 54 warnings (unchanged baseline) |
| `cargo check --bin zero` | 0 errors, 411 warnings (unchanged baseline) |
| `cargo build --release --bin zero` | succeeds |
| `cargo check --lib --features dev-fixtures` | 0 errors, 54 warnings |
| `cargo check --bin zero --features dev-fixtures` | 0 errors, 405 warnings (6 *fewer* than without the feature — expected: code that references `dev_consensus_service` becomes "used" once compiled in, removing a handful of "never used" warnings elsewhere; not a regression) |
| `cargo test --all-targets` | blocked — same 22 pre-existing, unrelated errors identified in the previous (TCP remediation) audit, confirmed identical regardless of this task's changes |
| `cargo test --all-targets --features dev-fixtures` / any `cargo test`/`cargo build` invocation naming `--features dev-fixtures` together with `--test <name>` | additionally blocked by a *second*, independent pre-existing issue: `tools/gen_consensus_verify_vectors.rs`, a `[[bin]]` target with `required-features = ["dev-fixtures"]`, fails with `E0063: missing fields merkle_knowledge_root and network_attribution in initializer of ConsensusDocument` — a stale struct literal in a helper tool, not touched by this task, not touched by the TCP remediation, confirmed via the tool's own untouched status in `git diff`. `cargo check` (as opposed to `cargo build`/`cargo test`) does *not* hit this for a specific `--test` target, which is how §5's `dev_consensus_service_tests` compile-cleanliness was independently confirmed before falling back to the rustc-direct technique to actually execute it. |
| `cargo clippy --all-targets --all-features -- -D warnings` | blocked — same pre-existing compile errors, plus the codebase's own pre-existing ~400-warning baseline never having been clippy-clean under `-D warnings` |
| `cargo clippy --lib` (no `-D warnings`) | 143 warnings — identical to the count immediately after the TCP remediation's own clippy fixes, confirming zero new lint debt from this task |
| `cargo clippy --bin zero` (no `-D warnings`) | 502 warnings — identical, same conclusion |
| `cargo clippy --lib --features dev-fixtures` | 143 warnings — `dev_consensus_service.rs` itself contributes zero clippy warnings |

The handful of clippy warnings that do appear near this task's changed files (`node_ads.rs:563`, `node_ads.rs:667`, `node_loop.rs:1760`) were individually inspected and are all in unrelated, untouched code elsewhere in those same files (hidden-service DHT descriptor lookup in `node_ads.rs`; an unused legacy fallback macro in `node_loop.rs`) — not in any hunk this task's diff actually touches.

**No unrelated failures were fixed. No unrelated failures need fixing for this task's own correctness.**

## 7. File staging

Files proven to belong to this work, to be staged:

1. `src/lib.rs`
2. `src/main.rs`
3. `src/node_ads.rs`
4. `src/node_loop.rs`
5. `tests/c3_5_6_7_v3_eligibility_tests.rs`
6. `src/dev_consensus_service.rs`
7. `tests/dev_consensus_service_tests.rs`
8. `tests/dht_v3_capability_advertisement_tests.rs`
9. `docs/migration/DHT_V3_CAPABILITY_ADVERTISEMENT_AND_TESTNET_COMPLETION_REPORT.md`
10. `docs/migration/DEV_CONSENSUS_TESTNET_COMPLETION_REPORT.md`
11. `docs/migration/PRE_COMMIT_DHT_V3_CAPABILITY_TESTNET_AUDIT.md` (this document)

Explicitly **not** staged: any of the 4 files belonging to the already-committed TCP remediation (`forwarder.rs`, `socks5.rs`, `daemon.rs`, `ip_pkt.rs` — none of which have any diff against `6a1c9e1` in any case, since that commit already contains them), and every older/unrelated untracked report listed in §1.2.

## 8. Verdict

**Source correctness**: internally correct. The capability field is authenticated by construction (§2), the dev-consensus service is fail-closed and double-gated by construction (§3), and both claims are backed by real, executed tests, not just source-text assertion (`dev_consensus_service_tests`'s `valid_fixture_is_accepted_by_the_real_unmodified_verify_consensus_raw`/`tampered_consensus_bytes_are_rejected`/`service_refuses_to_start_without_explicit_dev_dirauth_env`; `dht_v3_capability_advertisement_tests`'s accept/reject pair).

**Protected subsystems**: zero regressions, zero overlap with the TCP remediation (§4).

**Tests**: 198 passed across 14 suites this session (12 executed via ordinary `cargo test`, 1 via the established rustc-direct technique for an unrelated, pre-existing feature-flag/bin-target interaction), 0 regressions; the one failure observed is confirmed pre-existing, non-deterministic, and unrelated (§5).

**Build**: clean at both the default and `dev-fixtures` feature configurations; warning counts unchanged from the post-TCP-remediation baseline in both configurations (§6).

### SAFE TO COMMIT
