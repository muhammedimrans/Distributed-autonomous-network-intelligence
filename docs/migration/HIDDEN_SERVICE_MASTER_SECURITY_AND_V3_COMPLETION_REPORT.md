# Hidden-Service Security + Replay + V3 Migration — Master Phase Completion Report

**Baseline:** `09f88d0` (`fix(hidden-service): remove circuit identifier telemetry leak`)
**Prior authoritative material:** `docs/migration/RUNTIME-6_HIDDEN_SERVICE_V3_ARCHITECTURE_AUDIT.md`, `docs/migration/HIDDEN_SERVICE_SECURITY_HARDENING_COMPLETION_REPORT.md`
**Scope:** one controlled master phase — audit, decide, implement what is architecturally safe, test, security-review, report. No commit, no push.

---

## 1. Current hidden-service architecture (revalidation)

Nothing in the codebase relevant to this architecture changed between the Runtime-6 audit and this phase's baseline except the already-known Part A telemetry fix (`hs_relay.rs`/`obs.rs`, commit `09f88d0`), which touches only a log line, not architecture. This phase re-confirms Runtime-6's trace rather than re-deriving it from nothing, and extends it exactly where this phase's own work (Part 2, Part 3) required deeper tracing.

**Re-confirmed facts** (full citations in the Runtime-6 audit):
- Hidden services run on a self-contained call graph (`hs_circuit.rs::build_hs_circuit`, `intro_circuit.rs`, `rendezvous_circuit.rs`, `hs_vanguard.rs`) entirely separate from the general VPN circuit builder.
- Handshake: `0x30` PQ-hybrid (X25519 + ML-KEM-768, via `crypto::hybrid_derive_keys` → `crypto::SessionKeys`), not `V3SessionKeys`/`handshake_engine`.
- Onion format: classical `packet::RelayCell`/`RelayPayload`, layered with `crypto::onion_encrypt`/`onion_decrypt` — not `WireCell`.
- Circuit ID: 32-bit, flag-namespaced (`HS_CIRCUIT_ID_FLAG`), not V3's 8-byte `cid`.
- Path/vanguard selection: `node_ads`/`HsVanguardManager`, never `directory::select_path_require_v3`/`is_v3_capable`.
- `require_v3`, `V3SessionKeys`, `WireCell`, `build_one_circuit_v3`: zero references anywhere in the hidden-service subsystem.

**New tracing this phase added** (needed to resolve Part 2 — see §3): the per-hop AEAD nonce `crypto::onion_decrypt` parses from every `RelayCell.blob` is consumed and discarded inside `node_loop.rs`'s generic `MSG_RELAY` receive dispatch, one layer above any hidden-service-specific code. `CircuitState.replay: ReplayWindow` (shared with the classical `MSG_CELL` path) exists on the struct but is never checked for the `MSG_RELAY` path anywhere in `node_loop.rs` — confirmed by an exhaustive grep for `.replay.check_and_insert` (exactly two call sites in the whole file, neither for `MSG_RELAY`). This gap is broader than hidden services alone (all relay-cell traffic lacks a relay-hop replay check), but this phase does not touch it — see §15.

**Architecture matrix** (unchanged from Runtime-6 §3, reproduced for this report's self-containedness):

| Property | Hidden Service | V3 Requirement | Compatible? |
|---|---|---|---|
| ML-KEM-768 | Yes, via `0x30` handshake | Yes, via `handshake_engine` | Partially — same primitive, parallel implementation |
| X25519 | Yes | Yes | Yes, same primitive |
| ML-DSA/Ed25519 relay auth | No — `0x31` deferred, `HsHopSpec::unauthenticated` universal | Yes, consensus-transcript-bound | No |
| `V3SessionKeys` | No — `crypto::SessionKeys` (3 fields) | Yes (9 fields) | No |
| `WireCell` | No — classical `RelayCell` | Yes | Numerically yes, structurally no |
| Forward onion | Custom per-hop `onion_encrypt` | `WireCell` peel | No |
| Backward onion | Flat blind-forward | `onion_bwd` multi-hop peel | No |
| Replay protection | **Now partial** — splice path content-hash dedup (this phase); intro-registration nonce cache (pre-existing); no ordering/staleness anywhere | `SlidingReplayWindow`, seq-based | Structurally different, but no longer absent |
| Poisson mixing | Partial — ordinary hop-forwarding shares `mix_queue`; splice/control-reply paths bypass it | Full | Partial, genuinely compatible where it applies |
| CID/session model | 32-bit + `RendezvousCookie` | 8-byte `cid` | No |
| `require_v3` | Never referenced | Hard-fails without it | No |

Only one cell in this matrix changed relative to Runtime-6: **replay protection**, from "No" to "partial" — see §3.

---

## 2. Replay vulnerability

Confirmed exactly as Runtime-6 and the prior hardening report found: the rendezvous-splice data path (client↔service traffic after RP join) had zero replay protection. `packet::RelayCell` — the actual wire struct the RP forwards — carries only `circuit_id: u32` and `blob: Vec<u8>`, no sequence or nonce field. No document authorizes adding one (and the task explicitly forbids inventing one).

---

## 3. Replay solution

**Solved within the hidden-service-specific files, using an existing candidate identity this phase newly evaluated: the authenticated payload itself.**

### Candidate evaluation (per the task's required preferred order)

| Candidate | Uniqueness | Authenticity | Available where needed? | Verdict |
|---|---|---|---|---|
| **A. Existing authenticated sequence/counter** | N/A | N/A | `RelayCell` has none; `IntroEntry.sequence` is one-directional/service-scoped, not splice-scoped | Not available |
| **B. Existing authenticated nonce, safely propagated** | High (fresh per hop-encrypt call) | Yes, AEAD | The per-hop `onion_decrypt` nonce exists but is discarded by shared, non-HS-specific `node_loop.rs` dispatch *before* hidden-service code runs; propagating it means modifying that shared dispatch's function signature and all three call sites | Available in principle, but only by reaching outside hidden-service-specific code — see §15 |
| **C. Existing authenticated rendezvous/session identity + safe replay state** | High, if keyed on content | Yes — see below | **Yes, entirely within `hs_relay.rs`/`rendezvous.rs`** | **Chosen** |
| D. Small shared-dispatch propagation change | — | — | Same as B, deferred to §15 | Not implemented this phase |
| E. New wire field | — | — | Forbidden by the task | Not implemented |

**Option C, concretely:** `raw` — the plaintext `RelayPayload::Data` content the RP is about to splice-forward — has already passed `onion_decrypt`'s AEAD verification against the sending circuit's own `circuit_key` by the time hidden-service code sees it (an invalid/forged blob never reaches this point at all). Because the hidden-service application layer (`hs_client::encrypt_cs`/`decrypt_sc`) derives a fresh XChaCha20-Poly1305 nonce from a monotonically-incrementing, never-reused `msg_nonce` counter for every message, distinct legitimate messages produce distinct ciphertext with overwhelming probability. A bounded dedup cache keyed on a domain-separated BLAKE2b-24 hash of `raw` therefore detects exact-byte-for-byte replay of an already-forwarded, authenticated payload — the definition of "replay" that matters here — without any wire-format change, new sequence field, or shared-dispatch modification.

### Implementation

- **`src/replay.rs`**: added `ReplayWindow::with_capacity(usize)` — purely additive; `ReplayWindow::new()` is now `with_capacity(WINDOW_SIZE)` and behaves identically to before for every existing caller. Added `#[derive(Clone, Debug)]` to the struct (both derivable from its existing `HashSet<[u8;24]>`/`VecDeque<[u8;24]>` fields; needed so `RendezvousEntry` can keep its own pre-existing `#[derive(Clone, Debug)]`).
- **`src/rendezvous.rs`**: added `SPLICE_REPLAY_WINDOW_CAPACITY = 4096` (matching Runtime-5's `V3_MIX_QUEUE_MAX` precedent for bounded caps in this codebase), `splice_content_hash(raw: &[u8]) -> [u8;24]` (`BLAKE2b-24("zero-hs-v1-splice-replay" || raw)`), a `SpliceForward` enum (`NotSpliced` / `Forward(CircuitRef)` / `Replay`), a `splice_replay: ReplayWindow` field on `RendezvousEntry` (initialized at both construction sites), and `RendezvousTable::check_splice_and_replay(circuit_id, raw) -> SpliceForward` — a single locked pass that finds the matching spliced entry (same lookup `get_other_circuit` used) and, **only once a match is found** (so ordinary non-spliced relay traffic never pays the hashing cost), hashes `raw` and checks/inserts it into that entry's own window.
- **`src/hs_relay.rs`**: the splice-forwarding arm now calls `check_splice_and_replay` instead of `get_other_circuit`, forwards on `Forward`, discards via `obs::event_discard(DiscardReason::Replay)` on `Replay`, and falls through to exit-node handling on `NotSpliced` — identical to the prior fall-through behavior for non-spliced traffic.

### Requirements checklist

- **Duplicate rejection**: yes — exact byte-for-byte replay of `raw` is rejected (tested).
- **Stale/out-of-window rejection "where semantics permit"**: semantics do not permit it — there is no ordering information anywhere on this path (matching `ReplayWindow`'s own pre-existing, inherent limitation for its classical use — nothing new introduced). Verified instead that a genuinely distinct message is still accepted after a replay was rejected, so the mechanism isn't over-broad.
- **Cross-circuit isolation**: yes — each `RendezvousEntry` owns its own `ReplayWindow`; tested with two independent spliced pairs sharing byte-identical payloads, each accepted independently.
- **Bounded memory**: yes — 4096-capacity window per entry, up to `RENDEZVOUS_TABLE_MAX` (1024) concurrent entries; worst case ≈ 1024 × ~180 KB ≈ 185 MB, only reached if every possible concurrent hidden-service circuit is simultaneously fully warmed — bounded, not unbounded.
- **Teardown cleanup**: yes, for free — the window lives inside the `RendezvousEntry` the table's `HashMap` owns; `remove()`/`sweep_expired()`'s existing `entries.remove`/`retain` drop it with the entry, no new cleanup code needed (tested).
- **Concurrency safety**: yes — protected by the table's existing `Mutex`; tested with 16 concurrent identical submissions, exactly one accepted.
- **Replay rejection before expensive processing**: yes — the check happens before the `onion_encrypt` + `socket.send_to` forward step.
- **No downgrade behavior**: confirmed — nothing that previously worked stops working; this is purely additive.

---

## 4. Telemetry security

Full sweep of all eleven hidden-service files' `println!`/`eprintln!` call sites (Part 3). Two genuine violations found beyond the already-fixed circuit-ID leak, both fixed; several other flagged lines reviewed and judged benign (documented below so the reasoning is auditable, not just the outcome).

**Fixed:**
1. `intro_point.rs::register()` logged a service-pubkey prefix (`hex::encode(&service_pubkey[..4])`) on every intro-point registration — the same violation class as the already-fixed `hs_relay.rs` circuit-ID leak, and in fact fires on the exact same event `hs_relay.rs`'s dispatch-level call already counts via `obs::event_hs_intro_register()`. Removed rather than duplicated (would have double-counted the same event).
2. `hs_listener.rs::poll_introduce2_via_circuit` Debug-printed (`{:?}`) the entire `HsMessage` received when it wasn't `Introduce1` — several variants (`RendezvousEstablish{cookie}`, `Rendezvous1{cookie, service_eph_pk, auth_tag}`) carry session tokens and authentication material directly into the log. Replaced with a new bare counter, `obs::event_hs_unexpected_intro_message()`.
3. Same function: the "wrong service" error `Debug`-embedded the full 32-byte `service_pubkey`, which reaches an `eprintln!` at its caller (`daemon.rs`'s intro-polling loop). Replaced with a closed, static error string, matching the pattern this codebase's other HS error returns already use (`intro_point.rs`'s `"rate limited"`, `"service not registered"`, etc.).

**Reviewed and judged not genuine violations** (documented so this isn't silent):
- `hs_listener.rs`'s `run_hs_listener`/`handle_hs_connection`'s `peer`/`bind_addr` logging: `bind_addr` is `127.0.0.1:<hs_port>` (traced to `daemon.rs:1371`, loopback only, never internet-facing) and `peer` is therefore always a loopback `SocketAddr` — not a real client IP in the anonymity-sensitive sense CLAUDE.md's list protects against. Left unchanged.
- `hidden_service.rs`'s domain-name and key-path logging (`[hs_identity] loaded identity for {} from {:?}`, `[hs] published: domain={} version={}`, etc.): this is the service operator's own daemon logging about its own identity/startup — not client-facing or traffic-correlating metadata, and not on CLAUDE.md's explicit forbidden list. An operator legitimately needs to see "my service started" in their own logs. Left unchanged.
- `hs_vanguard.rs`'s relay-address logging (vanguard pool additions/rotations/failures): this is infrastructure-topology diagnostic about the service's own vanguard selection, not client-identifying or traffic-destination metadata. Not on CLAUDE.md's list. Left unchanged, per "Remove ONLY genuine violations" — flagging every conceivably-sensitive line would exceed this phase's mandate and risk breaking legitimate operator diagnostics the task explicitly said to preserve.

**New `obs.rs` additions** (same established pattern as every prior fix in this class): `hs_unexpected_intro_messages: AtomicU64` counter, `event_hs_unexpected_intro_message()` (argument-free), `ObsSnapshot` field, `snapshot()` wiring, one Prometheus export block. No new logging framework.

---

## 5. Vanguard analysis (Part 4)

No code change. Findings, reconfirmed from Runtime-6 and extended per this phase's explicit question ("does the current security model *require* capability"):

- `hs_vanguard::HsVanguardManager` sources candidates from `NodeAd` (DHT gossip), which has no `ml_kem_768` field; `NodeCandidate` (the type actually filtered) has no capability field of any kind, only `address`/`signing_pk`/`x25519_pk`/`rep_score`/`is_blacklisted`.
- **Does the current hidden-service security model require V3/ML-KEM capability information for vanguard selection? No.** Hidden-service circuits use their own independent, already-post-quantum `0x30` handshake regardless of which relay is picked as guard/L2/L3/intro/RP — vanguard selection today has no interaction with the V3 runtime (`WireCell`/`V3SessionKeys`) at all, so there is no functional gap a capability filter would close *for the hidden-service protocol as it exists today*. A capability field would only become relevant if/when hidden services adopt the V3 runtime — a decision this phase does not make (§8).
- **Persisted `VanguardEntry`/`VanguardStore`**: in-memory-adjacent JSON, no `#[serde(default)]`/versioning on any field today. Adding a field without that defensive pattern would silently discard existing persisted vanguard sets on next load (parse failure → empty default) — a real regression risk if this is ever done, independent of whether it's V3-related.
- **Conclusion, per the task's explicit instruction not to force V3 capability where the architecture doesn't require it**: no schema addition is made or recommended right now. If a future V3-migration decision (§8) makes vanguard capability filtering necessary, it would require (a) the same DHT-authorization ADR `CRITICAL3_ARCHITECTURE_DECISIONS.md` already identified as missing for the general case, since `NodeAd` itself has no capability field to filter on, and (b) the defensive-field-addition pattern (`Option<...>`/`#[serde(default)]`) for `VanguardEntry`. Neither is done here — correctly, since neither is required by anything that exists today.

---

## 6. Introduction circuit analysis (Part 5)

No code change. `intro_circuit.rs`/`intro_point.rs` were re-examined for whether the existing replay primitive, authenticated session handling, privacy rules, or PQ handshake could safely improve the intro path further, without converting it to `WireCell` (explicitly forbidden).

- **Existing replay primitive**: `hidden_service.rs` already has a working INTRODUCE2 nonce-replay cache (`nonce_seen`, bounded `VecDeque`+`HashSet`, 65,536 capacity) at the actual endpoint that matters — the service itself, which is where a replayed INTRODUCE2 would cause real harm (triggering a spurious rendezvous attempt). `intro_point.rs::prepare_forward` additionally rate-limits per source circuit. This is a reasonable defense-in-depth split (rate-limit at the relay, dedup at the endpoint) and was already in place before this phase.
- **Authenticated session handling / PQ handshake**: unaffected by this phase; `hs_circuit.rs` was not touched.
- **Conclusion**: the intro path's replay/privacy posture is already adequate for what it does today. No safe, locally-scoped improvement was identified that isn't either already present or would require the wire-format/protocol changes this phase's rules forbid. This is a confirmed-adequate finding, not a gap.

---

## 7. Rendezvous circuit analysis (Part 6)

Implemented in §3. Splice semantics: the RP terminates two independent circuits and cross-connects them by cookie (a one-time, rate-limited, single-consumption token — already protected by the existing `Waiting → Joined` state machine, reconfirmed intact and untouched by this phase's tests). The two legs use distinct `circuit_key`s, so their ciphertexts cannot collide in the hash space by chance — the basis for sharing one replay window per entry across both directions rather than needing two. CID mapping remains the pre-existing 32-bit `circuit_id` + linear-scan lookup (unchanged; `check_splice_and_replay` performs the same single-scan lookup `get_other_circuit` did). Return-path integrity (`send_hs_reply_to`, the control-message blind-forward) was not touched and is confirmed by diff scope (§9) to be unaffected. Cross-circuit isolation is now a tested property (§3), not just a pre-existing structural fact.

---

## 8. Hidden-service V3 decision (Part 7)

**Re-evaluated with this phase's own fresh evidence — verdict unchanged from Runtime-6: ARCHITECTURAL DECISION REQUIRED.**

The four options were assessed again rather than assumed:

- **Option A (permanent classical)**: has real, explicit architectural backing (architecture doc §13/D-10's freeze). This phase's Part 2 work is compatible with Option A as a baseline — the replay fix doesn't presuppose or block any future V3 decision either way.
- **Option B (optional V3)**: still requires the same undefined primitives Runtime-6 identified — `WireCell` payload layout for `0x0D`/`0x0E`, a cross-circuit splice primitive for the RP, a CID-scheme decision, relay authentication policy. None of these were resolved by this phase (correctly — none were in scope).
- **Option C (require_v3 applies to HS)**: not chosen, per the task's explicit instruction not to pick this "merely because normal VPN uses require_v3" — and for the same substantive reason Runtime-6 gave: it would make every `.zero` address unreachable under `require_v3=true` until Option B's design work exists, tested, and deployed.
- **Option D (separate HS-V3 profile)**: same undefined-primitive blockers as B.

**This phase's replay fix does not change this verdict in either direction.** It closes a real, independent security gap (§2–§3) using only mechanisms that already exist within the hidden-service subsystem's own wire format and code — it neither advances nor depends on any V3-migration decision.

---

## 9. Implemented changes

| File | Change | Part |
|---|---|---|
| `src/replay.rs` | `ReplayWindow::with_capacity`, `Clone`/`Debug` derive (additive, `new()` behavior unchanged) | 2 |
| `src/rendezvous.rs` | `SPLICE_REPLAY_WINDOW_CAPACITY`, `splice_content_hash`, `SpliceForward`, `RendezvousEntry.splice_replay`, `RendezvousTable::check_splice_and_replay` | 2 |
| `src/hs_relay.rs` | Splice-forwarding arm now replay-checked | 2 |
| `src/intro_point.rs` | Removed service-pubkey-prefix log line | 3 |
| `src/hs_listener.rs` | Removed `HsMessage` Debug-dump; removed pubkey from wrong-service error | 3 |
| `src/obs.rs` | `hs_unexpected_intro_messages` counter + `event_hs_unexpected_intro_message()` | 3 |

No changes to: `hs_circuit.rs`, `hs_v3.rs`, `intro_circuit.rs`, `rendezvous_circuit.rs`, `hs_vanguard.rs`, `hidden_service.rs`, `wire_cell.rs`, `handshake_engine.rs`, `handshake_runtime.rs`, `directory.rs`, `node_ads.rs`, any ZDIL file, `daemon.rs`, `node_loop.rs`. Confirmed by `git diff --name-only` (§ below).

---

## 10. Tests

Two test files, 24 tests total, all passing:

**`tests/hidden_service_security_hardening_tests.rs`** (Part A, one test updated this phase to match the new splice-forwarding shape): 9/9.

**`tests/hidden_service_master_phase_tests.rs`** (new, this phase): 15/15 —

| Test | Requirement covered |
|---|---|
| `splice_first_message_is_forwarded_to_the_other_circuit` | Replay first-message acceptance |
| `splice_duplicate_payload_is_rejected` | Duplicate rejection |
| `splice_distinct_message_after_a_rejected_replay_still_forwards` | Not over-broad (closest available analogue to stale/out-of-window, given no ordering exists) |
| `splice_replay_check_works_symmetrically_from_either_leg` | Correctness of the shared, content-keyed design |
| `non_spliced_circuit_id_returns_not_spliced` | Fallback path preserved |
| `splice_replay_state_is_isolated_across_different_spliced_pairs` | Cross-circuit isolation |
| `removing_the_entry_drops_its_replay_state_with_it` | Teardown cleanup |
| `concurrent_identical_submissions_only_one_is_forwarded` | Concurrency safety |
| `replay_window_with_capacity_behaves_like_new_but_smaller` | `ReplayWindow::with_capacity` correctness |
| `splice_content_hash_is_deterministic_and_distinguishes_distinct_payloads` | Hash function correctness |
| `relay_cell_still_has_no_sequence_field_after_the_splice_replay_fix` | Confirms no wire-format change |
| `hs_unexpected_intro_message_counter_increments_with_no_identifier_argument` | Telemetry fix #2 |
| `prometheus_output_exposes_new_counter_with_no_prohibited_label` | Telemetry fix #2, no forbidden label |
| `intro_registry_register_no_longer_logs_a_service_pubkey_prefix` | Telemetry fix #1 |
| `hs_listener_no_longer_debug_dumps_unexpected_hs_message_or_pubkey` | Telemetry fixes #2 and #3 |

Hidden-service correctness items 10–14 from the task's list are covered as follows: intro circuit (10) and PQ handshake (13) — unaffected, confirmed by diff scope (`hs_circuit.rs`/`intro_circuit.rs` untouched); rendezvous (11) — `splice_first_message_is_forwarded_...` plus the pre-existing `rendezvous_establish_then_join_is_single_use_protected...` test (Part A file) together exercise the full establish→join→splice flow; vanguard (12) — unaffected, confirmed by diff scope (`hs_vanguard.rs` untouched); return path (14) — unaffected, confirmed by diff scope (`send_hs_reply_to`/`hs_circuit.rs` untouched). Items 15–19 (V3 migration tests) are not applicable — no V3 migration was implemented (§8).

---

## 11. Regression results

All 9 established suites re-run against the freshly rebuilt lib, plus both hidden-service test files:

| Suite | Result |
|---|---|
| Critical-1 | 13/13 ok |
| Critical-2 | 10/10 ok |
| C3-1 | 9/9 ok |
| C3-2 | 18/18 ok |
| C3-5/6/7 | 21/21 ok |
| Runtime-2 | 10/10 ok |
| Runtime-3 | 10/10 ok |
| Runtime-4 | 18/18 ok |
| Runtime-5 | 20/20 ok |
| Hidden-Service Security Hardening (Part A) | 9/9 ok |
| Hidden-Service Master Phase (this phase) | 15/15 ok |

**Total: 153/153.**

---

## 12. Build/clippy results

| Check | Result | vs. baseline (`09f88d0`) |
|---|---|---|
| `cargo check --lib` | clean, 55 warnings | unchanged |
| `cargo check --bin zero` | 2 errors (pre-existing `record_handshake_err`, `daemon.rs:3978,4351`), 61 warnings | unchanged |
| `cargo test --all-targets` | blocked by the same pre-existing bin errors before any test target builds | unchanged, pre-existing |
| `cargo test --lib` | blocked by a pre-existing, unrelated compile error in `src/zdil/privacy_filter.rs`'s own test module (`Drop`-trait struct-update-syntax move errors) — confirmed pre-existing and outside this phase's scope (ZDIL was not touched, per instruction); verified `ReplayWindow`/`rendezvous` changes instead via the established rlib-based integration-test technique (§10) | pre-existing, not introduced by this phase |
| `cargo clippy --lib --all-features -- -D warnings` | 144 errors, **zero in any of the 6 touched files** | unchanged count, all pre-existing |
| `cargo clippy --bin zero --all-features -- -D warnings` | same 144 lib errors (halts before bin-specific checks) | unchanged |

No unrelated baseline blocker was fixed, per instruction.

---

## 13. Security findings (adversarial review, Part 12)

Reviewed against each named threat:

- **Replay**: closed for the rendezvous-splice data path (§3). Still open, unchanged by this phase: the general `MSG_RELAY` relay-hop replay gap in `node_loop.rs` (broader than hidden services, §15), and ordering-based (as opposed to duplicate-based) replay detection anywhere in the HS subsystem, since no sequence data exists to detect it with.
- **Downgrade**: none introduced. `ReplayWindow::new()`'s behavior for its existing classical-path caller is provably unchanged (delegates to `with_capacity(WINDOW_SIZE)`, identical constant). No existing check was weakened or removed to make this phase's work easier.
- **Key substitution**: not affected by this phase; no key-handling code was touched. The splice-replay hash is keyed on `raw`'s *content*, not any key material, and doesn't participate in key derivation or authentication decisions — it only deduplicates already-AEAD-verified bytes.
- **Cross-circuit confusion**: directly tested (§10) — isolated per `RendezvousEntry`, and the lookup itself (`check_splice_and_replay`) reuses the exact same circuit-ID matching `get_other_circuit` always used, so no new confusion surface was introduced.
- **Circuit-ID leakage**: closed (Part A, this session's prior phase) and reconfirmed untouched by this phase's tests.
- **Peer-address leakage**: reviewed across all 11 HS files (§4); the one address-adjacent log site reviewed (`hs_listener.rs`'s loopback `peer`) is not a real leak, as traced to its loopback-only `bind_addr`.
- **Destination leakage**: not applicable to the files touched this phase — no destination-address logic was added or changed.
- **Timing leakage**: unchanged from Runtime-6's finding (RP-splice and control-reply paths still bypass Poisson mixing) — this phase did not add or remove any mixing behavior; the new replay check is a fixed, content-length-independent hash computation (BLAKE2b is not secret-input-dependent in a way that would introduce a new timing side channel distinguishable from the existing AEAD-verify cost already paid one step earlier in the same call chain).
- **Unauthorized relay selection**: unaffected — no path-selection or vanguard-selection code was changed (§5).
- **Service identity substitution**: the `hs_listener.rs` fix specifically removes a Debug-dump that could have let an attacker's log-visible junk cause a service-identity-shaped string to appear in logs; the actual identity check itself (`service_pubkey != identity.verifying_key`) was not weakened — only its error message's content changed, not its logic.

---

## 14. Dead-code candidates (Part 11, do not delete)

| Current code | Caller graph | Migration condition | Proof needed | Deletion candidate? |
|---|---|---|---|---|
| `rendezvous::RendezvousTable::get_other_circuit` | **Zero callers as of this phase** (its only caller, `hs_relay.rs`, now calls `check_splice_and_replay` instead) | None — already fully superseded within this same phase | Confirm no external crate/test depends on the old signature (grep confirms none) | **Yes, now** — new finding this phase, protected only by the file's pre-existing `#![allow(dead_code)]` |
| `hs_v3::VanguardManager`/`VanguardNode`/`IntroPointPow` | Zero callers outside own tests (Runtime-6 finding, unchanged) | None — pre-existing, independent of this phase | Already confirmed by Runtime-6 | Yes, now (pre-existing finding, restated) |
| `hs_circuit.rs`'s `0x30` handshake / `crypto::SessionKeys` path | Live, load-bearing | Whether HS migrates to `V3SessionKeys` (§8) | Full parity/security test suite + production observation period | Not yet — contingent on an architectural decision not made this phase |
| Classical `RelayCell`/`RelayPayload` HS framing | Live, load-bearing | Whether `0x0D`/`0x0E` gets a real `WireCell` payload layout (§8) | Spec ADR + vectors + interop tests | Not yet |

---

## 15. Remaining architectural decisions

Everything Runtime-6 already identified remains open and is not re-litigated here. This phase adds one item, narrower than the general V3-migration question:

- **Whether to thread the per-hop onion-layer nonce through `node_loop.rs`'s generic `MSG_RELAY` dispatch**, enabling a `ReplayWindow`-based check for *all* relay-cell traffic (not just the hidden-service splice case this phase closed). This was evaluated as Candidate B in §3's table and found available in principle but requiring changes to shared, non-hidden-service-specific dispatch code — outside what "hidden-service security hardening" authorizes touching unilaterally. The gap this would close (`CircuitState.replay` present but never checked for `MSG_RELAY`) is general, not hidden-service-specific, and fixing it well would need its own scoped decision about whether the fix protects only spliced HS traffic or the general relay-forwarding path.

---

## 16. Recommended next phase

1. **Independent of any V3 decision**: consider whether the general `MSG_RELAY` relay-hop replay gap (§15) merits its own scoped hardening phase — it's a real, if narrower-impact (relay-hop replay, not the splice-specific gap this phase closed, which is already fixed), pre-existing gap affecting all relay traffic.
2. **Independent of any V3 decision**: delete `rendezvous::get_other_circuit` (§14) in a small, low-risk cleanup pass, now that it's genuinely dead — not part of this phase per its "do not delete" instruction, but worth flagging as immediately actionable.
3. **Gated on a human/product decision, not this audit**: draft the ADRs Runtime-6 and this phase both identify as missing before attempting any hidden-service V3 work — most valuably, the `require_v3` scope statement (cheap, closes a real "silent gap" in what the flag promises users) and the RP-splice cross-circuit primitive design (the hardest blocker, needed before Option B/D can even be scoped).

---

## Diff scope verification

```
$ git diff --name-only
src/hs_listener.rs
src/hs_relay.rs
src/intro_point.rs
src/obs.rs
src/rendezvous.rs
src/replay.rs
tests/hidden_service_security_hardening_tests.rs
```
(plus the new, untracked `tests/hidden_service_master_phase_tests.rs` and this report). Zero matches for `wire_cell|handshake_engine|handshake_runtime|directory\.rs|dirauth|node_ads|zdil|hs_circuit|hs_v3|intro_circuit|rendezvous_circuit|hidden_service\.rs|hs_vanguard|daemon\.rs|node_loop\.rs` against this file list.

---

## FINAL STATUS

**COMPLETE**

Part 2 (rendezvous-splice replay protection) and Part 3 (telemetry sweep) are both fully implemented, tested (24/24 new tests, 153/153 total including regression), and verified against the build/clippy baseline with zero deviation in the touched files. Part 4 (vanguard) and Part 5 (intro circuit) concluded no safe change was needed, with reasoning recorded rather than assumed. Part 7 (V3 decision) is **ARCHITECTURAL DECISION REQUIRED**, as it was before this phase and as the evidence still supports — this is not a blocker on the phase's own completion, since the phase's own objective ("complete as much of the remaining hardening/migration work as can be done safely") explicitly anticipated that the V3-migration portion would not be implementable, and scoped the phase to stop that part and continue with the independently safe work, which is exactly what happened. No source was committed or pushed. No files were deleted. No further phase was started.
