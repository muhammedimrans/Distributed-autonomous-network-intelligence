# Hidden-Service Security Hardening — Completion Report

**Baseline:** `8a3b49c` (`docs(architecture): record hidden service V3 migration boundary`)
**Authoritative audit:** `docs/migration/RUNTIME-6_HIDDEN_SERVICE_V3_ARCHITECTURE_AUDIT.md`
**Scope:** the two concrete security/privacy findings independent of the hidden-service V3 migration decision — circuit-ID telemetry (Part A) and rendezvous-splice replay protection (Part B). Hidden-service V3 migration remains **ARCHITECTURAL DECISION REQUIRED** and was not touched.

---

## 1. Circuit-ID logging finding

`src/hs_relay.rs`'s `dispatch_hs_message`, in the `HsMessage::IntroduceRegister` arm, logged:

```rust
eprintln!(
    "[{}] [hs] IntroduceRegister service={} circuit={}",
    bind,
    hex::encode(&service_pubkey[..4]),
    cid
);
```

`cid` (the circuit ID) is on CLAUDE.md's forbidden-telemetry list verbatim ("circuit IDs"). This is a genuine, live violation — confirmed present at the audited baseline and unrelated to any V3-migration decision. A full re-scan of `hs_relay.rs`'s other `eprintln!` call sites (`Introduce1`, `RendezvousEstablish`, `Rendezvous1`, `RendezvousJoined`, `IntroduceRegisterAck` arms) found no other identifier leaks — every other log line there formats only `bind` and, on error paths, a static `&'static str` error message (`"rate limited"`, `"service not registered"`, `"table full"`, `"not found"`, `"already consumed"`, `"expired"` — traced to `intro_point.rs::prepare_forward` and `rendezvous.rs::establish`/`join`, all closed-set static strings, no embedded identifiers).

## 2. Replay vulnerability

The rendezvous-splice data path (`hs_relay.rs::handle_relay_payload`, the `RelayPayload::Data` arm matched via `hs_state.rendezvous_table.get_other_circuit(cid)`) has no replay protection: `packet::RelayCell` — the actual wire struct the RP forwards — carries only `circuit_id: u32` and `blob: Vec<u8>`, confirmed by exhaustive struct-literal construction in the new test suite and by its `serialize()` producing exactly `[MSG_RELAY][4-byte circuit_id][blob]`, nothing else. This matches the Runtime-6 audit's finding exactly.

Investigating further for this task turned up the precise reason no nonce reaches this code, which the original audit didn't need to trace this deeply: the per-hop AEAD nonce that `crypto::onion_encrypt` prepends to every relay-cell blob (`[nonce:24][ciphertext]`, `crypto.rs:336-352`) **is consumed and discarded by `crypto::onion_decrypt` inside `node_loop.rs`'s generic `MSG_RELAY` receive dispatch**, one layer above where any hidden-service-specific code (`hs_relay.rs`) ever runs (`node_loop.rs`'s "forward relay on already-known circuit" and pending-circuit-resolution call sites). By the time `handle_relay_payload` sees `raw: Vec<u8>` inside `RelayPayload::Data(raw)`, that nonce no longer exists in scope — see §4 for why this rules out reusing it without exceeding this task's scope.

Separately, `src/circuit.rs`'s `CircuitState` struct (shared by both `MSG_CELL` and `MSG_RELAY` circuits in `node_loop.rs`) already has a `replay: ReplayWindow` field, but a full grep of `node_loop.rs` (`.replay.check_and_insert`) found only **two** live call sites in the entire file: one for V3 WireCells (`SlidingReplayWindow`, unrelated) and one for the classical `MSG_CELL` path (`ReplayWindow`, keyed on the outer transport-cell nonce). **No code anywhere calls `state.replay.check_and_insert` for the `MSG_RELAY`/`RelayCell` receive path** — meaning the underlying gap is broader than just hidden services (all relay-cell traffic, HS or not, lacks a relay-hop replay check today). This report does not attempt to fix that broader, non-HS-specific gap — see §10.

The application-level encryption between HS client and service (`hs_client::encrypt_cs`/`decrypt_sc`) uses a `msg_nonce: u64` that is **never transmitted on the wire at all** — both sides derive the same nonce deterministically from a locally-incremented counter (`nonce_cs`/`nonce_sc`, starting at 0, `hs_listener.rs`/`socks5.rs`). The RP is deliberately content-opaque to this layer (it never decrypts it, by design — "The RP is opaque to the content," `hs_relay.rs`'s own comment) and could not read this counter even if it wanted to, without breaking that opacity guarantee.

## 3. Exact implementation changes

**Part A only** — Part B made no code changes (§4).

- `src/obs.rs`: added `hs_intro_registrations: AtomicU64` to `ObsCounters` (with its static initializer), a new argument-free `pub fn event_hs_intro_register()`, and the corresponding `ObsSnapshot` field, `snapshot()` wiring, and one new Prometheus-exposition block (`zp_hs_intro_registrations_total`) in `render_prometheus()`. Follows the exact pattern the file's own `SEC-DOWNGRADE-02` fields already established (doc comment explaining what used to be logged, argument-free function signature, coarse aggregate counter).
- `src/hs_relay.rs`: the `IntroduceRegister` arm's `eprintln!` (circuit ID + service-pubkey-prefix) was replaced with `crate::obs::event_hs_intro_register();`. The actual registration call (`hs.intro_registry.register(...)`) is untouched — only the telemetry line changed. A comment explains the change and cites the same pattern.

No new logging framework was added — this reuses the existing `obs` module verbatim, the same primitive every other privacy-log fix in this codebase (SEC-DOWNGRADE-02) already used.

## 4. Replay-state design

**No replay-state code was written.** Per the task's own explicit instruction — *"If the existing hidden-service wire format does NOT contain sufficient sequence/nonce information to implement sound replay protection, STOP and report: ARCHITECTURAL DECISION REQUIRED. Do not invent a sequence field."* — that condition is met, for a precise, narrow reason:

- **`SlidingReplayWindow` (seq-based) is not adaptable here**: it requires a monotonic `u64` sequence. Nothing in `RelayCell`, `CircuitRef`, or `RendezvousEntry` carries one (confirmed by exhaustive struct-literal construction in the test suite — §6). Inventing one would mean adding a field to the hidden-service wire format, which the task explicitly forbids.
- **`ReplayWindow` (nonce-based, `[u8;24]`, the classical primitive already used by `node_loop.rs`'s `MSG_CELL` path) is the right *algorithm* for this problem** — a bounded FIFO nonce-dedup cache is exactly what a splice path with no ordering guarantee needs. The blocker is not the algorithm; it's that **no nonce reaches the code where the check would run**. The candidate nonce (the per-hop AEAD nonce `onion_decrypt` already parses) is consumed and discarded one layer above any hidden-service-specific file, inside `node_loop.rs`'s generic `MSG_RELAY` receive dispatch — shared, unmodified, non-HS-specific code that also carries all non-hidden-service relay traffic.
- Threading that nonce down to `hs_relay.rs` would require changing `handle_relay_payload`'s signature and its three call sites inside `node_loop.rs` — a file this engagement has treated with particular care across every prior Runtime phase, explicitly enumerating exactly which lines each phase touched. That's not a wire-format change and not a protocol redesign in the sense the task forbids, but it *is* a change to shared, non-HS-specific relay-dispatch code reached from outside the properly-scoped hidden-service files this task named — exactly the kind of reach beyond "the two concrete findings" the task's own scope boundary and this engagement's established caution around `node_loop.rs` argue against doing unilaterally.
- The application-level nonce (`hs_client`'s `msg_nonce`) cannot be used either, in principle, without breaking the RP's deliberate content-opacity: it's never on the wire, it's synchronized state private to the two endpoints, and the RP is specifically designed not to be able to read it.

**This is exactly the condition the task told me to stop at.** No sequence field was invented; no wire format was changed; no node_loop.rs relay-dispatch signature was altered without that being an explicit, named decision for someone with the authority to accept touching that shared code path.

## 5. Security properties

- **Part A**: `hs_intro_registrations` is an `AtomicU64`, argument-free, incremented with no way to pass an identifier — enforced by the function signature itself (the same enforcement pattern every other `obs.rs` event function uses). The IntroduceRegister event is still observable in aggregate (operational counter preserved); the circuit ID and service-pubkey prefix are no longer recoverable from any log or metric.
- **Part B**: no security property changed — the pre-existing gap (no replay protection on the rendezvous-splice data path) remains exactly as documented in the Runtime-6 audit, now with a more precise root-cause trace. Nothing was weakened; nothing was silently downgraded. The pre-existing, *working* single-use protection on the separate establish/join handshake step (`RendezvousTable::join`'s `Waiting → Joined` state machine — a second join for the same cookie is rejected with `"already consumed"`) was verified intact and untouched (§6).

## 6. Tests

`tests/hidden_service_security_hardening_tests.rs`, 9 focused tests, all passing:

| # | Test | Proves |
|---|---|---|
| 1 | `circuit_id_no_longer_logged_in_hs_relay_intro_register_arm` | No `eprintln!(` call remains in the arm; no `circuit={}` format string; no service-pubkey-prefix logging |
| 2 | `hs_intro_register_counter_is_wired_into_hs_relay_source` | The new `obs::event_hs_intro_register()` call is present, and the real registration call is untouched |
| 3 | `no_other_forbidden_identifier_logged_in_introduce_register_arm` | No print-family macro at all remains in the arm |
| 4 | `event_hs_intro_register_counter_increments_with_no_identifier_argument` | Real execution: counter increments correctly, function takes no arguments |
| 5 | `prometheus_output_after_hs_intro_register_carries_no_prohibited_label` | Real execution: metrics output exposes the new counter and contains none of `peer`/`circuit`/`cid`/`destination`/`addr`/`upstream`/`pubkey` |
| 6 | `relay_cell_wire_format_carries_no_sequence_or_nonce_field` | Real execution: `RelayCell` round-trips as exactly `[MSG_RELAY][circuit_id][blob]` — the evidentiary basis for the Part B finding |
| 7 | `circuit_ref_and_rendezvous_entry_carry_no_sequence_field` | Real execution: exhaustive struct-literal construction of `CircuitRef` proves its exact field set has no sequence/replay field |
| 8 | `rendezvous_establish_then_join_is_single_use_protected_and_unaffected_by_part_a` | Real execution: first `join()` succeeds, a second `join()` for the same cookie is rejected — the pre-existing handshake-step protection (distinct from the ongoing-data-splice gap) is intact |
| 9 | `splice_forward_logic_in_hs_relay_is_unchanged_by_the_intro_register_fix` | Source-text: `get_other_circuit`/`onion_encrypt`/`send_to` splice-forwarding block is present and unmodified |

Categories 2 ("rendezvous first-message acceptance") and 8 ("state cleanup after teardown") from the task's requested list are covered by test 8 (first join = first-message acceptance for the handshake step) and are otherwise not applicable: categories 3–7 (duplicate/stale/cross-circuit/concurrent replay rejection, teardown cleanup) all presuppose a replay mechanism that Part B correctly did not implement, per §4. Writing tests against a nonexistent mechanism would be misleading rather than useful, so they were omitted rather than faked.

`obs.rs` and `packet.rs`/`rendezvous.rs` are lib-shared, so tests 4–8 run for real against the compiled `zero_protocol` lib. `hs_relay.rs` is bin-only (`mod hs_relay;` only in `main.rs`), so tests 1–3 and 9 use the established source-text-assertion technique for bin-only wiring, consistent with every prior phase of this engagement.

## 7. Regression results

All 9 established suites re-run against the freshly rebuilt lib, plus the new 9-test file:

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
| **Hidden-Service Security Hardening (new)** | **9/9 ok** |

**Total: 138/138.**

## 8. Build/clippy status

| Check | Result | vs. baseline (`8a3b49c`) |
|---|---|---|
| `cargo check --lib` | clean, 55 warnings | unchanged |
| `cargo check --bin zero` | 2 errors (both pre-existing `record_handshake_err`, `daemon.rs:3978,4351`), 61 warnings | unchanged, identical content |
| `cargo test --all-targets` | blocked by the same pre-existing `cargo check --bin zero` errors before any test target builds | unchanged, pre-existing |
| `cargo clippy --lib --all-features -- -D warnings` | 144 errors, **zero in `src/obs.rs` or `src/hs_relay.rs`** | unchanged count, all pre-existing, none in touched files |
| `cargo clippy --bin zero --all-features -- -D warnings` | same 144 lib errors (clippy halts at the lib stage before reaching bin-specific checks) | unchanged |

No unrelated baseline failure was fixed, per instruction.

## 9. Hidden-service V3 architecture status

**Unchanged.** `git diff --name-only` shows exactly `src/hs_relay.rs` and `src/obs.rs` modified. A targeted grep of the diff against every V3-hidden-service-architecture file name (`wire_cell`, `handshake_engine`, `handshake_runtime`, `directory.rs`, DirAuth, DHT/`node_ads`, ZDIL, `hs_circuit`, `hs_v3`, `intro_circuit`, `rendezvous_circuit`, `rendezvous.rs`, `hidden_service.rs`, `hs_vanguard`) returns zero matches. `require_v3`, path selection, ML-KEM identity, and legacy-deletion code were not touched. The Runtime-6 verdict — **ARCHITECTURAL DECISION REQUIRED** for hidden-service V3 migration — stands exactly as written; nothing in this task moved it in either direction.

## 10. Remaining architectural decisions

Everything the Runtime-6 audit already identified remains open (wire payload layout for `WireCell`-framed `0x0D`/`0x0E`, the RP-splice cross-circuit primitive, the HS CID scheme, `require_v3`'s documented scope, vanguard candidate sourcing). This task adds one narrower, newly-precise item:

- **Whether to thread the existing per-hop onion-layer nonce through `node_loop.rs`'s generic `MSG_RELAY` receive dispatch so hidden-service (and potentially all relay) code can implement replay protection using the classical `ReplayWindow` primitive.** This is smaller in scope than the full hidden-service-V3 question — it doesn't touch the wire format, doesn't require WireCell, and doesn't require a session-key change — but it does mean modifying `handle_relay_payload`'s signature and its three call sites in `node_loop.rs`, a shared, non-HS-specific, carefully-scoped-in-every-prior-phase file. Given this task's explicit scope boundary and the value of getting a second opinion before touching that particular file outside its own dedicated phase, this is flagged rather than done unilaterally. Whoever makes this call should also decide whether the fix, once made, protects only the rendezvous-splice case or the general `MSG_RELAY` path for all relay traffic — the current gap (`CircuitState.replay` field present but never checked for `MSG_RELAY`) is not hidden-service-specific.

---

## FINAL STATUS

**BLOCKED — ARCHITECTURAL DECISION REQUIRED**

Part A (circuit-ID telemetry) is fully **COMPLETE**: implemented, tested (9/9), regression-clean (138/138 total), build/clippy unchanged from baseline. Part B (rendezvous-splice replay protection) correctly resolved to the task's own defined STOP condition — no sequence/nonce field exists within the properly-scoped hidden-service wire format to build sound replay protection on, and the one existing nonce that could serve this purpose is discarded outside hidden-service-specific code, one layer up in `node_loop.rs`'s shared relay dispatch, which this task's scope does not authorize touching unilaterally. No source was committed or pushed. Hidden-service V3 implementation was not started.
