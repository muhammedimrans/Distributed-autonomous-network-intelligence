# V3 Handshake Failure — Reputation Policy Decision

**Baseline:** `b2860aa` (`refactor(cleanup): remove dead legacy support modules`)
**Nature of this document:** architectural/product policy analysis. No code was written or modified. `src/reputation.rs` and `src/daemon.rs` were read-only inputs.

---

## 1. Problem statement

`cargo check --bin zero` fails with 2 errors: `ReputationStore::record_handshake_err` is called from both V3 handshake-failure paths in `src/daemon.rs` (`build_one_circuit`'s V3-opportunistic branch, line 3978; `build_one_circuit_v3`, line 4351) but was never implemented. `FINAL_BUILD_BLOCKER_INVESTIGATION.md` and `FINAL_BUILD_BLOCKER_RESOLUTION_REPORT.md` (both read in full) independently established that no authoritative source specifies the penalty magnitude, and that inventing one — or inventing a configuration mechanism to defer the choice — would itself constitute undocumented policy. This document is the governance step those two reports called for: decide the policy, or state precisely what must be decided by whom before code can be written.

## 2. Current reputation architecture

Read in full from `src/reputation.rs` (457 lines):

**Score model:** `ReputationEntry.score: f32`, initialized at `SCORE_INITIAL = 25.0`, clamped to `[SCORE_MIN=0.0, SCORE_MAX=100.0]` on every `adjust()` call. `SCORE_BLACKLIST = 10.0` is the threshold below which `check_blacklist()` sets `blacklisted = true` (checked after every negative-delta event; never checked after positive events). Blacklisted nodes get `weight() = 0` unconditionally regardless of score (`ReputationStore::weight`), removing them from `pick_weighted()` path selection. Recovery is automatic and passive: `decay_all()` (called periodically, e.g. on save) pulls every score 2%/call (`DECAY_RATE = 0.02`) toward `DECAY_TARGET = 50.0`, and un-blacklists a node once its score exceeds `SCORE_BLACKLIST + 5.0 = 15.0` — there is no manual/operator un-blacklist path in this file.

**Existing events and their deltas:**

| Method | Delta | Counter incremented | Blacklist check | Diagnostic log |
|---|---|---|---|---|
| `record_handshake_ok` | `+2.0` | none | no | `handshake_ok score={:.1}` |
| `record_circuit_success` | `+1.0` | `metrics.circuit_builds`, `metrics.circuit_successes` | no | none |
| `record_circuit_failure` | `−10.0` | `failures`, `metrics.circuit_builds`, `metrics.circuit_failures` | **yes** | `circuit_fail score={:.1}→{:.1}` |
| `record_timeout` | `−5.0` | `timeouts`, `metrics.circuit_timeouts` | **yes** | `timeout score={:.1}→{:.1}` |
| `record_reply_ok` | `+1.0` + latency-tier bonus (`+1.0`/`−2.0`) | none | no | none |

`adjust()` (the shared internal delta-applier) increments `successes` on any positive delta but has **no symmetric general-purpose failure counter** — each negative-delta method bumps its own named field (`failures` for circuit failure, `timeouts` for timeout) explicitly. There is no field on `ReputationEntry` already named or shaped for "handshake failure."

**Identity/keying:** the store is keyed by hex-encoded Ed25519 pubkey (`pubkey_to_rep_key`) — explicitly designed so "a node cannot change its identity without losing its reputation history" (own doc comment). A legacy `ip:port`-keyed migration path exists for old entries. Thread safety: `ReputationStore` holds a plain `HashMap`, no internal locking — callers (`daemon.rs`) are responsible for synchronization (consistent with every existing `record_*` method, which takes `&mut self`).

**Persistence:** `save()`/`load()` read/write JSON to `~/.zero_protocol/reputation.db` (with a one-time legacy-path migration from `~/.zero/reputation.json`). No in-band runtime configuration: every `DELTA_*`/`SCORE_*`/`DECAY_*` value is a hardcoded `pub const`, never read from a config file, environment variable, or consensus parameter.

**Runtime/config behavior:** none. Confirmed (re-verified this session, matches prior investigation): `grep -n "config|Config|env::var|from_toml|toml::" src/reputation.rs` returns nothing relevant to scoring constants.

## 3. Handshake failure classification (repository evidence)

`client_handshake_v3` (`src/handshake_runtime.rs:112`, read in full) returns `Result<V3SessionKeys, String>` — a single untyped error string covering every possible failure. Its own doc comment (lines 108–111) states the scope explicitly:

> *"Any failure (timeout, network error, echo mismatch, capability violation, decapsulation failure, auth tag mismatch) returns an `Err(String)` and NEVER performs an automatic downgrade to V2."*

Tracing the function body, these collapse into three structurally distinct layers, **already present as distinct code paths today**, but flattened to `String` before reaching `daemon.rs`:

| Layer | Concrete failures in code | Evidence |
|---|---|---|
| **Transport/I/O** | UDP `send_to` error; `recv_from` error; deadline timeout with no response at all | `handshake_runtime.rs:157,171,172` — plain `format!()` on an `std::io::Error` or a bare timeout string |
| **Wire/protocol parsing** | Malformed `WireCell`; unexpected `packet_type`; malformed `HandshakeMessage` payload | `handshake_runtime.rs:186,189,209,213` |
| **Cryptographic verification** (`client_complete` → `HandshakeError`, `handshake_engine.rs:33-52`) | `LowOrderPoint` (all-zero DH output — low-order point or adversarial pubkey), `DecapsulationFailed` (malformed ML-KEM ciphertext or mismatched key), `EchoMismatch` (relay echoed a different protocol_version/suite_id than the client sent), `CapabilityViolation` (relay granted a capability it wasn't asked for), `AuthTagMismatch` (constant-time-compared auth tag does not match) | `handshake_engine.rs`, `handshake_runtime.rs:219` |

**This directly answers the task's Step 2** — the answer is **E: ambiguous signal, composed of at least three structurally distinguishable sub-causes that the current code conflates**:

- The **transport layer** (A/B/D-adjacent) cannot distinguish an honest relay that is merely slow or unreachable (B — transient network failure, or D — the client's own routing/NAT problem) from an on-path adversary silently dropping packets to the relay to make it look unresponsive (a real attack, discussed in §4).
- The **wire/protocol parsing layer** can indicate a buggy or incompatible relay build (C — protocol incompatibility) or a malformed/corrupted transit (B) — both benign — or a relay/on-path attacker sending deliberately malformed bytes (A).
- **Only the cryptographic-verification layer (`HandshakeError`)** produces a signal that is difficult to explain as accidental: an `AuthTagMismatch` or `LowOrderPoint` from a relay whose static keys came from the **verified consensus** (never the wire — this codebase's own invariant, confirmed elsewhere in this engagement) is the strongest available evidence of actual misbehavior (A) rather than transient conditions.

**Critical implementation gap this classification surfaces:** none of this structure reaches `daemon.rs` today. `client_handshake_v3` returns `String`; the call site does `Err(e) => { rep.record_handshake_err(&hop_addr_str); return Err(format!("...{}", e)); }` — `e` is only ever interpolated into a message, never matched. **Any policy that wants to treat these three layers differently (Option E) requires a source change to `client_handshake_v3`'s return type**, not just an addition to `reputation.rs`. This is a scope fact, not a preference, and materially affects §5–7 below.

## 4. Security analysis

For each policy option (defined precisely in §5), the exploit surface if it were implemented today:

**Attacker capability assumed:** an adversary who can either (a) run relays and behave arbitrarily during handshakes it participates in, or (b) sit on the network path to an honest relay (without compromising it) and selectively drop/delay/corrupt UDP packets — both capabilities already assumed elsewhere in this codebase's threat model (architecture D-09).

- **Reputation poisoning of honest relays via induced timeout (path (b) attacker):** if *any* transport-layer failure (timeout, unreachable) applies the same penalty as a cryptographic-verification failure, an attacker who can degrade the path to a specific honest relay (packet dropping, selective jamming) can drive that relay's score down and eventually past `SCORE_BLACKLIST`, removing it from path selection — without ever touching the relay itself. This is a **targeted-relay-exclusion DoS**, and it is the single sharpest risk this analysis surfaces. It scales with how large the transport-layer penalty is and how aggressively `check_blacklist` is invoked.
- **Reputation-scoring evasion by a genuinely malicious relay:** conversely, if only cryptographic-verification failures are penalized (a narrow reading of Option E), a malicious relay can simply not respond at all (triggering the unpenalized transport-timeout path) instead of responding with an invalid handshake — escaping scoring entirely while still degrading client experience and wasting the client's circuit-build attempt. This is the mirror-image failure mode: a policy that is too narrow lets a relay game which failure category it produces.
- **Forced circuit churn:** any per-hop reputation penalty on handshake failure, applied at circuit-build time, retries the hop selection and therefore burns an attempt. An attacker who can reliably fail handshakes against many honest relays (whether via path degradation or by being selected and then stalling) can increase overall circuit-build latency/failure rate network-wide, a second-order DoS against the client population rather than a specific relay. This risk is present under *every* option that assigns any non-zero negative delta, including sibling-reuse options, and is bounded primarily by rate (how many hops/circuits an attacker can influence), not by which magnitude is chosen.
- **Sybil resistance:** unaffected either way by this specific decision — reputation is keyed by Ed25519 pubkey (§2), and standing up new Sybil identities to avoid an accumulated handshake-failure penalty is already possible for any negative-delta event in the existing model (`record_circuit_failure`, `record_timeout`); this decision does not make that easier or harder than it already is for those two events.
- **False-positive risk (network noise, not attack):** ordinary UDP loss on the public internet is expected and non-adversarial. Any option that penalizes bare timeouts at circuit-failure-equivalent severity (`−10.0`) risks blacklisting relays that are simply on lossy paths from a given client — a false positive with real availability cost, not a security property.

**Comparison conclusion:** the transport-layer/crypto-layer conflation identified in §3 is not an abstract concern — it is the direct cause of the two opposing exploit paths above (targeted exclusion vs. scoring evasion). Any option that does not structurally separate these layers inherits both risks simultaneously; there's no numeric choice of penalty that escapes this, because the vulnerability is in *what triggers* the penalty, not its size.

## 5. Policy options — evaluated

| | **A: No penalty** | **B: Reuse sibling constant** | **C: New dedicated constant** | **D: Configurable/tunable** | **E: Separate auth-failure vs. transport-failure** |
|---|---|---|---|---|---|
| False-positive risk | None (no action taken) | High if `DELTA_CIRCUIT_FAIL` (−10.0) reused for bare timeouts on lossy paths | Same as B unless magnitude specifically chosen to be small | Depends entirely on chosen value(s) — same risk as B/C at whatever default ships | Low for crypto-layer half (verification failures are rarely accidental); same as B/C risk for the transport-layer half unless *that* half is also made lenient |
| Sybil resistance | Unaffected (neutral) | Unaffected | Unaffected | Unaffected | Unaffected |
| DoS / targeted-exclusion vulnerability (§4) | **None** — this is the only option immune to the induced-timeout attack, because no signal drives any score change | High — full exposure to induced-timeout poisoning | High — same exposure regardless of exact magnitude, unless magnitude is engineered to be negligible (which converges toward Option A) | High by default unless the *default* is engineered low — but choosing that default is itself the undecided policy question | **Reduced** — transport-layer failures can be weighted separately (or not at all) from crypto-verification failures, directly addressing the §4 finding, but only for the sub-portion actually separated |
| Scoring-evasion vulnerability (§4) | High (already true today — a compile-blocked build cannot penalize any handshake failure; but if "resolved" by doing nothing, this persists forever) | Low-moderate (any uniform penalty removes the incentive to prefer silent timeout over honest failure, since both cost the same) | Same as B | Same as B, contingent on the chosen value applying uniformly | Low — explicitly designed to close this gap by making both failure classes costly, just by different amounts |
| Operational impact | Zero relay ever loses reputation for handshake failure, including genuinely misbehaving/broken relays — this is a real, not hypothetical, cost, since it means the score can never reflect handshake reliability at all | Immediate — relays on lossy client paths risk blacklisting on the existing `−10.0`/`−5.0` schedule, same operational profile as `record_circuit_failure`/`record_timeout` today | Same order of magnitude as B unless a deliberately small constant is chosen (itself a policy call) | Depends on default | More nuanced operational profile, but requires operators/clients to reason about two scoring lanes instead of one |
| Consistency with current model | Inconsistent — every other negative circuit-build event (`record_circuit_failure`, `record_timeout`) is scored; leaving this one unscored is a special case requiring its own justification | High — literally reuses existing constants and pattern | Consistent in *shape* (negative delta + counter + blacklist check + log), novel in magnitude | Consistent in shape, introduces the first-ever config-driven reputation constant (novel precedent) | Consistent in shape, but requires a structurally new signal path (typed error) that doesn't exist for any other event today |
| Implementation complexity | Trivial — implement `record_handshake_err` as a documented no-op (or, more honestly, delete the call sites and don't call anything) | Low — one method mirroring `record_circuit_failure`/`record_timeout` exactly | Low — same shape, one new named constant | Moderate — requires building `reputation.rs`'s first configuration-loading mechanism from scratch (§2: none exists today) | **High** — requires changing `client_handshake_v3`'s return type from `Result<_, String>` to a typed/categorized error, threading that category through both `daemon.rs` call sites, *and* adding the `reputation.rs` method(s) — a multi-file change touching the handshake runtime adapter, not just reputation accounting |
| Backward compatibility | Full — no schema change, no behavior change for existing entries | Full — same `ReputationEntry` schema, new event type only | Full if a new field is added (`ReputationEntry` already uses `#[serde(default)]` on `metrics` for exactly this kind of additive migration); minor version-skew risk if a JSON field is added without ensuring old on-disk entries deserialize | Full for the store schema; introduces a new question of what happens to already-running deployments with no explicit config (the "default" problem again) | Full for the store schema; the return-type change to `client_handshake_v3` is source-internal (not on the wire), so no wire/spec compatibility impact, but is a larger internal-API change |
| New configuration required? | No | No | No | **Yes — none exists today (§2); this option's cost lives almost entirely in building that mechanism from nothing** | No new *configuration*, but new *typed error plumbing* through the handshake runtime |

## 6. Recommendation

**No single option can be selected from evidence alone.** Every option except A requires choosing at least one number this task explicitly forbids inventing (Options B/C/D all reduce to "pick a magnitude," which is exactly what `FINAL_BUILD_BLOCKER_INVESTIGATION.md` already found unrecoverable from any authoritative source, and this document's independent search confirms remains true). Option A requires no number, but is not evidence-neutral either: it is itself a policy choice (handshake failures never affect reputation, permanently, as a matter of design) that nothing in the architecture, ADRs, or `reputation.rs`'s own pattern of scoring every other negative circuit-build event supports as the intended behavior — it would be *inventing the opposite* policy by omission. Option E is the only option that directly resolves the concrete dual-exploit finding in §4, but it cannot be scoped as "one method on `ReputationStore`" — it requires a source change to the handshake runtime's error type, which is new production behavior beyond what this task authorizes analyzing-without-implementing.

**Therefore: REPUTATION POLICY DECISION REQUIRED.** This is not a deferral for lack of analysis — §3–5 above are the complete analysis this task asked for — it is the analysis concluding that the remaining step is a decision only whoever owns reputation-scoring and Sybil-defense policy for this network can make, because it requires accepting a specific trade-off between the two opposing DoS/exploitation risks identified in §4, not resolving an ambiguity that more code-reading could clear up.

## 7. Governance questions that must be answered

In priority order — §7.1 gates everything else:

1. **Scope: does the fix penalize handshake failure as a single undifferentiated event (B/C/D), or does it require first separating transport/protocol/cryptographic failure causes (E)?** This determines whether the eventual fix is a `reputation.rs`-only change or also requires modifying `client_handshake_v3`'s return type in `handshake_runtime.rs` — a materially larger and differently-scoped piece of work, and itself arguably deserving its own implementation task rather than being bundled into "implement `record_handshake_err`."
2. **If undifferentiated (B/C/D): is the §4 targeted-exclusion-via-induced-timeout risk accepted, or must it be mitigated some other way** (e.g., a higher per-hop retry count before penalizing, a separate consecutive-failure threshold, requiring corroboration from multiple client vantage points)? Accepting this risk is a legitimate answer, but it must be an explicit, stated acceptance — not a side effect of picking a number without discussing it.
3. **What magnitude, if B/C/D is chosen** — reuse `DELTA_TIMEOUT` (−5.0), reuse `DELTA_CIRCUIT_FAIL` (−10.0), or a new named constant, and if new, what value and why. `FINAL_BUILD_BLOCKER_INVESTIGATION.md` §5 already showed the two existing failure constants differ 2× for a deliberate severity reason (timeout vs. outright circuit-build failure) — the new value's relationship to that existing spectrum needs to be stated, not assumed.
4. **What counter (if any) does this event increment on `ReputationEntry`?** `failures` (implying "this is a kind of circuit failure"), `timeouts` (implying "this is a kind of timeout" — inaccurate for the crypto-verification sub-case per §3), or a new field (requires an additive schema change, which is safe per §5's backward-compatibility row but is itself a choice with its own naming/semantics to settle).
5. **Does this event participate in `check_blacklist()`?** Every existing negative-delta event does; a deliberate exception would need its own justification given §2's "consistency with current model" finding.
6. **Is this reputation constant itself Frozen or Versioned for future changes?** The architecture document's own freeze-tier table already answers this generally ("reputation constants" is a Versioned-tier category, §3 of `FINAL_BUILD_BLOCKER_INVESTIGATION.md`) — this question exists only to confirm the new constant, once chosen, is explicitly recorded as Versioned in whatever tracking mechanism the project uses for tunable parameters (today, none — see §2's "no configuration" finding — so this may itself surface a need to formalize where Versioned-tier constants are recorded, beyond "a `pub const` in the source").

## 8. Implementation contract (specification only — not implemented)

This section specifies what `record_handshake_err` (or, if Governance Question 1 resolves toward Option E, a small family of methods) would need to do **once §7's questions are answered**. Nothing below is authorized for implementation by this document.

### If Governance Question 1 resolves to B/C/D (undifferentiated event)

```
pub fn record_handshake_err(&mut self, node_id: &str) {
    // 1. capture `before = self.score(node_id)` for the diagnostic log
    // 2. self.adjust(node_id, DELTA_HANDSHAKE_ERR)   // magnitude: Governance Q3
    // 3. increment the counter chosen in Governance Q4 on the ReputationEntry
    //    (e.g. e.get_or_create(node_id).handshake_failures += 1, requiring a
    //    new #[serde(default)] field for backward-compatible deserialization
    //    of on-disk entries written before this field existed)
    // 4. self.check_blacklist(node_id)                // per Governance Q5
    // 5. eprintln!("[reputation] {} handshake_err score={:.1}→{:.1}", node_id, before, self.score(node_id));
    //    — matches record_circuit_failure/record_timeout's existing log shape;
    //    node_id only (hex pubkey or legacy-prefixed string), never an IP,
    //    port, circuit ID, or payload byte — required by this repo's own
    //    forbidden-telemetry-fields rule (CLAUDE.md), already the pattern
    //    every sibling method follows
}
```

- **Input parameters:** `node_id: &str` (the same hex-pubkey-or-legacy key every other `record_*` method takes) — no new parameter type needed for this branch, since the call sites already have only `hop_addr_str` available (a `String`, not the raw error).
- **Thread safety:** identical to every existing method — `&mut self`, caller-synchronized, no new concern introduced.
- **Tests:** one test mirroring the existing `record_circuit_failure`/`record_timeout` unit-test shape: (a) single call moves score by exactly the chosen delta and clamps correctly at boundaries; (b) repeated calls cross `SCORE_BLACKLIST` and set `blacklisted = true`; (c) the chosen counter increments; (d) `decay_all()` still recovers a handshake-penalized entry the same way it recovers a circuit-failure-penalized one (no special-casing needed if the shape matches).

### If Governance Question 1 resolves to E (separated causes) — larger contract, spans two files

- `handshake_runtime.rs`: `client_handshake_v3`'s return type changes from `Result<V3SessionKeys, String>` to something that preserves the existing `String` (for the existing `format!("V3 handshake failed for hop {}: {}", i + 1, e)` error message, unchanged) *plus* a discriminant — e.g. `Result<V3SessionKeys, V3HandshakeError>` where `V3HandshakeError` wraps `{ kind: V3HandshakeErrorKind, detail: String }` and `V3HandshakeErrorKind` is `Transport | Protocol | Crypto(HandshakeError)`, reusing the existing three-layer split identified in §3 verbatim.
- `daemon.rs`: both call sites' `Err(e) => { rep.record_handshake_err(&hop_addr_str); ... }` become `Err(e) => { rep.record_handshake_err(&hop_addr_str, e.kind); ... }` (or two distinctly-named methods, `record_handshake_transport_err`/`record_handshake_crypto_err` — a naming choice, not specified further here).
- `reputation.rs`: one method (or a `kind`-dispatching internal match) applying a magnitude and counter chosen per-kind — both still Governance Questions 2–5, just answered twice instead of once.
- **This branch is explicitly out of scope for "implement `record_handshake_err`" as a single build-blocker fix** — it is a handshake-runtime change with its own testing surface (does the new error type preserve every existing error message string byte-for-byte, since those strings are user/log-facing today) and arguably belongs in a dedicated follow-up task, not bundled into this one.

## 9. Build impact

Once Governance Questions 1–5 are answered and Section 8's contract is implemented (whichever branch applies):

- **`cargo check --bin zero`** will pass — both call sites (`daemon.rs:3978`, `daemon.rs:4351`) resolve to a real method, and no other change is needed to satisfy the compiler; this is confirmed by both call sites having identical signatures (`rep.record_handshake_err(&hop_addr_str)` in the B/C/D branch) and both already being the *only* two callers repository-wide (§4 of `FINAL_BUILD_BLOCKER_INVESTIGATION.md`, re-confirmed unchanged this session).
- **What remains blocked afterward** (unaffected by this decision, confirmed unchanged from `PRE_COMMIT_FINAL_LEGACY_CLEANUP_AUDIT.md` §5 and `FINAL_BUILD_BLOCKER_RESOLUTION_REPORT.md` §10):
  1. `tests/phase1i_zdil_adversarial_simulation_tests.rs` — pre-existing ZDIL test-compile break, unrelated to reputation, out of scope.
  2. `cargo clippy --all-targets --all-features -- -D warnings` — 143 pre-existing lib style-lint errors plus the ZDIL test-compile errors above, neither touching `reputation.rs`/`daemon.rs`'s handshake-error paths.
  3. The 10 ADR-scoped dead-code clusters classified `PRODUCT DECISION REQUIRED` in `FINAL_LEGACY_CODE_CLEANUP_COMPLETION_REPORT.md` — fully independent of this decision.
  4. Hidden-service V3 architecture question (`RUNTIME-6_HIDDEN_SERVICE_V3_ARCHITECTURE_DECISION.md`) — fully independent.

Resolving this one decision clears `cargo check --bin zero` specifically; it does not clear `cargo test --all-targets` or a clean `cargo clippy -D warnings` run, both of which remain gated by the unrelated pre-existing blockers above.

---

## FINAL DECISION

**REPUTATION POLICY DECISION REQUIRED**

The evidence search (§2–3), security analysis (§4), and option evaluation (§5) are complete and conclusive: no option can be selected without either (a) choosing a numeric penalty magnitude with no authoritative source (Options B/C/D), (b) adopting a permanent no-penalty stance that contradicts this codebase's existing pattern of scoring every other negative circuit-build event without itself being justified by any source (Option A), or (c) committing to a larger, differently-scoped source change to the handshake runtime's error type beyond a single `reputation.rs` method (Option E). §7 lists the six governance questions, in dependency order, that resolve this once answered by whoever owns reputation-scoring and Sybil-defense policy for this network. §8 specifies the exact implementation contract for both possible resolutions so that, once approved, the fix requires no further design work.
