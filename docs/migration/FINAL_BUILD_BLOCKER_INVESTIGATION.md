# Final Build Blocker Investigation — `ReputationStore::record_handshake_err`

**Baseline:** `60c8b41` (`fix(hidden-service): harden replay and telemetry`) + the subsequent, uncommitted `RUNTIME-6_HIDDEN_SERVICE_V3_ARCHITECTURE_DECISION.md`
**Scope:** the single remaining `cargo check --bin zero` blocker only. Read-only unless the intended behavior could be recovered exactly. No source was modified — see §8 for why.

---

## 1. Every caller of `record_handshake_err`

Exactly two, both in `src/daemon.rs`, both inside `build_one_circuit_v3`'s per-hop V3 handshake loop, both in the `Err(e)` arm of `client_handshake_v3(...).await`, immediately before a hard, fail-closed `return Err(...)` with **no fallback to a legacy handshake**:

```rust
// daemon.rs:3978 (inside build_one_circuit, V3-opportunistic branch)
Err(e) => {
    // FAIL CLOSED: V3 handshake failure MUST NOT automatically fall back to V2
    rep.record_handshake_err(&hop_addr_str);
    return Err(format!("V3 handshake failed for hop {}: {}", i + 1, e));
}

// daemon.rs:4351 (inside build_one_circuit_v3, the always-V3 builder)
Err(e) => {
    rep.record_handshake_err(&hop_addr_str);
    return Err(format!("V3 handshake failed for hop {}: {}", i + 1, e));
}
```

Both sites are structurally identical: a per-hop network handshake attempt failed, the circuit build is being aborted for that hop's peer specifically, and a reputation event was clearly intended to be recorded for that peer before propagating the error.

## 2. `ReputationStore` and all handshake reputation scoring

`src/reputation.rs` fully read. Relevant existing methods:

- `record_handshake_ok(node_id)` — exists, `+DELTA_HANDSHAKE_OK` (`= 2.0`), calls `touch()`, logs `[reputation] {} handshake_ok score={:.1}`. **Does not** increment any failure/success counter on `ReputationEntry`, **does not** call `check_blacklist`.
- `record_circuit_failure(node_id)` — the closest sibling *failure* event: `DELTA_CIRCUIT_FAIL = -10.0`, increments `ReputationEntry.failures` and `metrics.circuit_failures`, calls `check_blacklist(node_id)`, logs a before→after score line.
- `record_timeout(node_id)` — `DELTA_TIMEOUT = -5.0`, increments `ReputationEntry.timeouts` and `metrics.circuit_timeouts`, calls `check_blacklist(node_id)`, logs a before→after score line.
- `record_handshake_err` — **does not exist.** No method by this name, no similarly-named private helper, nothing commented out.

`ReputationEntry` (the per-node record) has `successes`, `failures`, `timeouts` counters — no `handshake_failures` field. `adjust()` (the shared internal delta-applier) increments `successes` whenever `delta > 0.0`, but has no symmetric "increment on negative delta" — each public `record_*` method is individually responsible for bumping its own counter, which is exactly why `record_circuit_failure`/`record_timeout` each do it explicitly. This confirms `record_handshake_err`, if implemented, would need to do the same for whichever counter it's meant to affect — and no counter field exists that's obviously "the" handshake-failure counter (unlike `failures`/`timeouts`, which map 1:1 to their events).

## 3. ADRs/specs/docs — handshake-failure reputation semantics

Searched all 26 ADRs (`document/decisions/0001`–`0026`), the architecture document (`document/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md`), and `spec/handshake.md`/`spec/wire.md`.

- **Architecture §0.2's freeze-tier table explicitly places "reputation constants" in the Versioned tier** (line 1316: *"...guard lifetime · circuit lifetime · rekey interval · stake minimums · reward weights and role multipliers · exit policy vocabulary · **reputation constants** · DirAuth count"*) — i.e., reputation penalty magnitudes are, by the architecture's own classification, **tunable operational parameters, not frozen, fixed, or spec-mandated values.** This is decisive: there is no single "correct" number for the architecture to have specified in the first place.
- D-09 (§0.3): *"Stake + reputation + DirAuth measurement as a three-part Sybil defence"* — establishes that reputation matters, says nothing about specific event-to-penalty mappings.
- ADR 0011 (`probation-first-seen.md`), the ADR most directly about reputation dynamics: zero mentions of `handshake`, `penalty`, or `delta` — it concerns new-relay probation periods, not per-event scoring.
- ADR 0017 (`phase-9-economics-and-accounting.md`), the one ADR where "handshake" and "reputation" co-occur: the match is about the economic-layer/packet-forwarding boundary ("no handshake... may require real-time settlement"), unrelated to reputation *penalty values*.
- `spec/handshake.md`/`spec/wire.md`: no mention of reputation at all — reputation scoring is entirely a client-side/local heuristic, not part of the wire protocol these files govern.

**No document anywhere specifies what a V3 handshake failure should cost a relay's reputation score.**

## 4. Git history — original intended implementation

```
$ git log --all --oneline -S "record_handshake_err" -- src/reputation.rs src/daemon.rs
5c1e873 feat(v3): integrate V3 protocol handshake runtime
```

Exactly one commit in the entire history (all branches) ever changed the occurrence count of this string — the commit that *introduced* both call sites (`daemon.rs:3978,4351`, confirmed via `git show 5c1e873 --stat`). That same commit's diff of `src/reputation.rs` is **empty** — it added the calls but never added the method. `5c1e873` is confirmed an ancestor of the current `HEAD`. Its own migration document (`docs/migration/V3_RUNTIME_CUTOVER_STEP0.md`, read in full at that commit) contains zero mentions of `reputation`, `record_handshake`, `penalty`, or `blacklist`.

**This is a genuine, original implementation gap from the V3 handshake runtime's initial integration — not a regression, not something that was ever implemented and later deleted.** Four subsequent test files in this engagement (`tests/runtime2_transcript_binding_tests.rs`, `runtime3_v3_health_monitor_tests.rs`, `runtime4_general_tcp_udp_return_tests.rs`, `runtime5_relay_mixing_and_backward_replay_tests.rs`) each independently document this exact gap in their own header comments, consistently attributing it to *"RUNTIME-1"* and treating it as pre-existing and out of each of those phases' own scope — this investigation is the first phase in this engagement actually tasked with resolving it.

## 5. Sibling success/failure reputation events

| Event | Delta | Counter incremented | Blacklist check | Diagnostic log |
|---|---|---|---|---|
| `record_handshake_ok` | `+2.0` | none | no | `handshake_ok score={:.1}` |
| `record_circuit_success` | `+1.0` (`DELTA_CIRCUIT_OK`) | `metrics.circuit_successes` | no | none |
| `record_circuit_failure` | `-10.0` | `failures`, `metrics.circuit_failures` | **yes** | `circuit_fail score={:.1}→{:.1}` |
| `record_timeout` | `-5.0` | `timeouts`, `metrics.circuit_timeouts` | **yes** | `timeout score={:.1}→{:.1}` |
| `record_reply_ok` | `+1.0` + latency-tier bonus/penalty | none | no | none |

The *pattern* for a failure-class event is clear and consistent: negative delta, increment a matching counter, call `check_blacklist`, log a before→after score. **The exact magnitude is not consistent across sibling failure events** — timeout and circuit-failure differ by 2x (`-5.0` vs. `-10.0`), reflecting a real, evidently deliberate severity distinction between "the circuit didn't respond in time" and "the circuit build failed outright." A V3 handshake failure sits ambiguously between these: it's not a full circuit-build failure (only one hop's handshake failed) but it *is* immediately fail-closed with no retry or fallback, arguably making it as consequential as a full circuit failure for that specific peer. Reasonable engineers could pick either existing constant, a new one, or a fraction of one — this is precisely the kind of judgment call that constitutes inventing policy, not recovering it.

## 6. Does an exact penalty value already exist in authoritative material?

**No.** Combining §3–§5: the architecture explicitly classifies reputation constants as tunable/versioned (not fixed by design), no ADR discusses handshake-failure-specific scoring, the commit that created the call sites never specified an intended value anywhere in its own migration documentation, and the closest sibling events (`record_circuit_failure`, `record_timeout`) use two *different* magnitudes for two different failure severities — with no textual basis for concluding which (if either) a V3 handshake failure should match.

---

## 7. Determination

**The semantics can be partially recovered** (a negative delta, a `check_blacklist` call, and a before→after diagnostic log, by clear analogy to `record_circuit_failure`/`record_timeout`'s shared pattern) — **but the specific penalty magnitude, and which `ReputationEntry` counter (if any new one) it should increment, cannot be recovered from any authoritative source.** This is exactly the condition this task's own instruction anticipated: *"If the penalty magnitude or semantics are genuinely unspecified: DO NOT INVENT IT."*

Per that instruction, **no implementation was made.** Choosing `-5.0`, `-10.0`, or any other value here would be this investigation inventing reputation-scoring policy — precisely what the architecture document's own "Versioned" classification (§3) reserves for a deliberate, separate decision, not something a build-blocker investigation should decide unilaterally by picking whichever existing constant looks closest.

---

## 8. Build/test/clippy state (documented, not fixed)

| Check | Result |
|---|---|
| `cargo check --lib` | Clean, 55 warnings (unchanged from every prior baseline this engagement has recorded) |
| `cargo check --bin zero` | **2 errors, both `record_handshake_err` not found** (`daemon.rs:3978,4351`), 61 warnings — unchanged, confirmed identical to every prior phase's baseline reading this session |
| `cargo test --all-targets` | Fails before reaching any test target — blocked by the same `cargo check --bin zero` errors, plus (independently) a pre-existing, unrelated `cargo test --lib` compile failure in `src/zdil/privacy_filter.rs`'s own test module (`Drop`-trait struct-update-syntax move errors, 22 errors) — confirmed pre-existing in every prior phase this session that invoked `cargo test --lib`, and explicitly out of scope here ("Do NOT modify ZDIL") |
| `cargo clippy --all-targets --all-features -- -D warnings` | Fails at the same `zdil/privacy_filter.rs` test-module compile error before reaching lint analysis (72 errors reported, same root cause) |

No file was modified to produce these results — they are the investigation's read-only findings, run to satisfy this task's explicit "Run:" section, not to demonstrate a fix.

---

## FINAL STATUS

**ARCHITECTURAL DECISION REQUIRED**

Specifically: **what penalty magnitude (and optionally, what new `ReputationEntry` counter) a fail-closed V3 handshake failure should apply**, given `-5.0` (timeout-equivalent), `-10.0` (circuit-failure-equivalent), or a distinct new constant are all textually defensible and none is authoritatively specified. Once that single number is decided by whoever owns reputation-scoring policy (explicitly a "Versioned"-tier, not "Frozen"-tier, decision per the architecture document's own classification — meaning it does not require a new ADR in the same sense the hidden-service V3 questions did, just an explicit product decision), the fix itself is mechanical and small: add one method to `src/reputation.rs` following the exact `record_circuit_failure`/`record_timeout` pattern (negative `adjust()` call with the decided constant, a counter increment, `check_blacklist`, a before→after diagnostic log), which would immediately resolve both `daemon.rs` call sites and close the entire remaining `cargo check --bin zero` gap in one edit.
