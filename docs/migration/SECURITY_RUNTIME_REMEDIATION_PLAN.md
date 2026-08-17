# Zero Protocol V3 — Security & Runtime Remediation Plan

**Status: PLANNING ONLY. No code changed while producing this document.**

Branch: `claude/zero-protocol-v3-audit-8kxac9`. Built on
`docs/migration/V3_COMPLETE_INDEPENDENT_VALIDATION_AUDIT.md`,
`docs/migration/R0_BUILD_RESTORATION_CHECKPOINT.md`, and
`docs/migration/R0_REMEDIATION_LEDGER.md`. All file:line citations below were re-verified
directly against the current working tree (which includes R0's mechanical build-restoration
fixes — none of which touched any line cited in this document; `daemon.rs` in particular is
untouched by R0).

---

## Critical 1 — Handshake Downgrade

### 1. Critical finding

A peer can obtain full circuit service using the weakest available handshake type
(unauthenticated, non-PQ classical `0x01`, or unauthenticated PQ `0x30`) regardless of
whether the relay or the client actually supports the authenticated `0x31` handshake. The
relay additionally, on its own initiative, silently falls back from `0x31` to an
unauthenticated `0x30`-shaped response whenever its own certificate is missing or expired —
with no teardown and no distinguishable failure signal to the client. This is a live,
network-reachable, silent authentication downgrade, not a latent or theoretical one.

### 2. Exact runtime call graph

```
incoming UDP datagram (node_loop.rs, relay-side receive loop)
  │
  ▼
msg_type = buf[0]                                  (no prior gate of any kind)
  │
  ├─ msg_type == packet::MSG_HANDSHAKE (0x01)  ──── node_loop.rs:1567 ─── handled unconditionally,
  │                                                                        no PQ, no identity/cert
  │                                                                        authentication at all
  │
  ├─ msg_type == packet::MSG_HANDSHAKE_PQ (0x30) ── node_loop.rs:1674 ─── handled unconditionally,
  │                                                                        hybrid X25519+ML-KEM-768,
  │                                                                        still UNAUTHENTICATED
  │
  └─ msg_type == packet::MSG_HANDSHAKE_PQ_AUTH (0x31) ─ node_loop.rs:1756
        │
        ├─ N-1 length check, N-2 all-zero eph key, N-3 pq_ek spot-check  (node_loop.rs:1764-1788)
        │
        ├─ own_node_id == None  ─────────────────────► send_fallback_0x30!("no cert")
        │                                                 (node_loop.rs:1841-1843)
        │
        ├─ now_ts > expiry_ts (cert expired)  ───────► send_fallback_0x30!("cert expired")
        │                                                 (node_loop.rs:1866-1868)
        │
        └─ else: continue to real 0x31 authenticated handshake (node_loop.rs:1870+)

send_fallback_0x30! macro body (node_loop.rs:1791-1837):
  builds a full, successful 0x30-shaped classical+PQ session
  (crypto::pq_encapsulate, crypto::server_session, crypto::hybrid_derive_keys),
  sends it, inserts it into `pending`, logs
  "0x31 → 0x30 fallback (<reason>) for <peer>" (node_loop.rs:1834),
  and `continue`s — i.e. this is a full success path, not an error path.
```

Client side (mirrors the same weakness in the opposite direction — the client's own choice
of handshake tier, not just what the relay will accept):

```
daemon::build_one_circuit (and its two near-duplicate siblings, build_one_circuit_tls,
build_one_circuit_v3's *sibling* build_one_circuit — see Critical 3)
  │
  ▼
let use_auth = !hop.ed25519_pk.is_empty();          (daemon.rs:3847, 4264, 4476)
let use_auth = use_auth && expected_id_opt.is_some(); (daemon.rs:3864, 4280, 4493)
  │
  ├─ true  → send MSG_HANDSHAKE_PQ_AUTH (0x31)
  └─ false → send MSG_HANDSHAKE_PQ (0x30), silently, no error, no operator signal
```

`use_auth` is computed purely from whether the *directory-provided hop descriptor* happens
to carry a non-empty `ed25519_pk` — structurally the same "downgrade driven by descriptor
content, not by attacker action" pattern already identified for `ml_kem_768` in Critical 3.

### 3. Root cause

Two independent, compounding defects:

1. **No minimum-handshake-tier policy exists anywhere.** Confirmed by exhaustive grep: no
   config field, consensus parameter, or per-peer state gates which of the three message
   types (`0x01`/`0x30`/`0x31`) a relay will accept, or which a client will attempt. (The
   only `require_auth`-named symbol in the entire codebase is `socks5.rs`'s unrelated local
   SOCKS5 proxy password gate — a different subsystem entirely, not wire-protocol
   authentication.)
2. **The `0x31` handler treats its own local certificate problems as a peer-facing
   business-as-usual event** (`send_fallback_0x30!`) rather than a hard failure. A cert
   that's missing or expired is the *relay's own* operational state, not something the
   remote peer did wrong — yet the code responds by silently downgrading the connection to
   an equivalent-quality-of-service, lower-security session instead of refusing service.

### 4. Existing safety controls

- N-1/N-2/N-3 checks (`node_loop.rs:1764-1788`) do reject malformed/all-zero `0x31`
  requests — real, but orthogonal to the downgrade problem (they harden the strong path,
  they don't gate the weak paths).
- `expected_node_id` mismatch (`node_loop.rs:1844-1850`) does hard-`continue` (discard, no
  response) rather than downgrade — this is the *one* place in the `0x31` handler that
  already does the right thing (fail closed) and is direct evidence the codebase's authors
  know how to write a fail-closed branch here; the cert-missing/cert-expired branches simply
  don't follow that same pattern.
- Transcript binding (`handshake_engine.rs`, V3 WireCell path only, not this legacy 0x30/0x31
  path) is unaffected by this finding — it's a separate protocol generation.
- The project's own regression-anchor test suite already tracks this exact defect as
  open: `tests/regression_anchors.rs:112-123`, anchor `EDS-002-T03`
  (`anchor_eds_002_t03_no_unauthenticated_handshake_fallback`), asserting `daemon.rs` does
  not contain the string `use_auth` — independently reconfirmed still present (17
  occurrences) by this session and the original audit.

### 5. Proposed minimal fix

Enforce, at the relay:

> **A `0x31` handshake attempt succeeds authenticated, or it fails closed. It never
> silently downgrades to a `0x30`-equivalent session.**

Concretely:
- Replace both `send_fallback_0x30!("no cert")` and `send_fallback_0x30!("cert expired")`
  call sites (`node_loop.rs:1842`, `:1867`) with a hard discard (`continue;`, no response
  sent), matching the pattern already used two branches earlier for
  `expected_node_id` mismatch (`node_loop.rs:1849`). This is a **local, single-function**
  change — delete the macro's success-path body, or (safer, avoids touching macro internals
  under a "don't break other things" mandate) simply do not invoke it and `continue`
  instead, at the two call sites, while leaving the macro definition itself present but
  provably unreachable (or remove the macro once both call sites are gone — a cleanup
  decision for implementation time, not this planning pass).
- Do **not** attempt to add a minimum-handshake-tier *policy* (config flag, consensus
  parameter) in the same change — that is a separate, larger design question (does the
  minimum apply per-network, per-relay-advertised-capability, per-consensus-epoch?) properly
  scoped to a dedicated ADR, not bundled into this fix. This plan's proposed fix closes the
  *silent* part of the downgrade (the relay's own cert failure never again produces a
  successful low-security session); it does not by itself prevent a peer from *choosing* to
  send `0x01`/`0x30` outright, which is the separate, larger "no minimum-tier policy" gap
  noted for completeness in §2 but classified separately below.

### 6. Files likely to change

- `src/node_loop.rs` — the two `send_fallback_0x30!` invocations (lines ~1842, ~1867).
- `tests/regression_anchors.rs` — anchor `EDS-002-T03` would flip from expected-fail to
  expected-pass once `use_auth`'s fallback path is removed (the anchor's own stated
  contract: "must fail against the current implementation and must pass once remediated").

### 7. Tests required

- A new or extended integration test asserting: a `0x31` request to a relay with no loaded
  certificate results in **no response sent and no session created** (not a `0x30`-shaped
  success).
- Same for a relay whose certificate is present but expired.
- Regression check that the `0x31` **happy path** (valid cert, unexpired) is completely
  unaffected — the existing `handshake_auth_tests.rs`/`handshake_auth_fixes.rs` suites should
  continue passing unmodified.
- Re-run `tests/regression_anchors.rs::anchor_eds_002_t03_no_unauthenticated_handshake_fallback`
  and confirm it now passes (and that the suite's meta-test `anchor_suite_is_currently_failing`
  is updated to reflect one fewer expected-failing anchor).

### 8. Regression risks

- Any relay operator whose certificate is currently unset or expired will, after this fix,
  stop accepting `0x31` connections entirely (fail closed) rather than silently continuing to
  serve clients over the weaker path. This is the **intended** security improvement, but it
  is an operational behavior change: such a relay would appear to go dark for
  authenticated-handshake clients rather than degrade gracefully. Operators need to be aware
  before this ships (candidate for a CHANGELOG/operator-notice entry at implementation time).
- No cryptographic primitive, wire format, or V3 WireCell path is touched — risk is confined
  to the legacy 0x30/0x31 classical/PQ handshake surface.

### 9. Rollback plan

Revert the two call-site changes in `node_loop.rs`; no schema, persisted-state, or
consensus-format change is involved, so rollback is a pure code revert with no data
migration concern.

### 10. Dependencies

None on Critical 2 or Critical 3. Independent of R0's remaining three build blockers (none
of which touch `node_loop.rs`'s `0x31` handler).

### 11. R0 or later phase?

**Later phase — this is a security fix, not build restoration.** It changes runtime
authentication behavior (a relay that previously accepted a class of connections will now
reject them). It belongs in a dedicated security-remediation phase with its own review,
not folded into R0 (which this session has been asked to keep to compile-only, non-behavioral
changes).

**Classification: SECURITY FIX.**

*(The broader "no minimum-handshake-tier policy exists at all" half of this finding — i.e.,
should relays/clients be able to refuse `0x01`/`0x30` outright, not just prevent `0x31`'s own
silent internal fallback — is a materially larger design question spanning consensus
parameters, backward compatibility with any relay that hasn't upgraded, and network-wide
rollout sequencing. That half is classified separately: **ARCHITECTURAL DECISION REQUIRED**,
and is out of scope for a "smallest remediation" pass.)*

---

## Critical 2 — Privacy Log Leakage

### 1. Critical finding

Peer IP addresses, circuit IDs, destination addresses, and per-circuit byte counts are
logged together — on the same line, in ordinary `stdout`/`stderr` — at more than two dozen
call sites in the live relay/client receive loops. For a Tor-like design this reconstructs
exactly the predecessor→successor correlation onion routing exists to make structurally
impossible. `CLAUDE.md`'s claim that CI greps for this is false as committed (confirmed
independently: no such check exists in `.github/workflows/ci.yml`; a draft was written but
never merged, per `version2/phase-08-wave0/CI_ADDITIONS.yml`'s own header).

### 2. Full call-site classification

Re-verified against the current tree (unchanged from the audited baseline — none of R0's
fixes touched these lines):

| File:line | Fields present together | Leak class |
|---|---|---|
| `node_loop.rs:1466` | `from` + `sequence` | peer IP + sequence |
| `node_loop.rs:1669` | `cid` + `from` | peer IP + circuit ID |
| `node_loop.rs:1749` | `from` used as a literal HashMap key in the log line itself | peer IP (as identifier) |
| `node_loop.rs:1982` | `cid` + `from` | peer IP + circuit ID |
| `node_loop.rs:1992`, `:1998` | `cid` only | circuit ID (no peer — lower severity, still a persistent identifier) |
| `node_loop.rs:2152` | `dest` + `from` | **destination + source**, on every Sphinx route insertion |
| `node_loop.rs:2196`, `:2210` | `cid` only | circuit ID |
| `node_loop.rs:2262` | `from` + `cid` | peer IP + circuit ID |
| `node_loop.rs:2318` | `dest` + `from` | **destination + source** (new-cid path, twin of :2152) |
| `node_loop.rs:2348` | `from` | peer IP |
| `node_loop.rs:2367`, `:2400` | `from` (+ `next_addr` at :2400) | peer IP (+ next-hop address) |
| `node_loop.rs:2456`, `:2468` | `upstream_from` + `reply_dest` | **upstream + destination**, on every Sphinx EXIT ICMP reply |
| `node_loop.rs:2557`, `:2559` | `from` (+ forwarding target at :2559) | peer IP (+ forwarding destination) |
| `node_loop.rs:2569` | `from` | peer IP |
| `daemon.rs:2803-2804` | `from_addr` + per-circuit byte count `n` | **peer IP + per-circuit byte count**, on every inbound poll that receives data |

Not flagged (false-positive check, carried over from the original audit and independently
reconfirmed): `bind` (the node's own listen address — self-identification, not a peer or
destination) and `node_monitor.rs`'s `bytes_relayed`/`packets_forwarded` (node-wide
aggregate atomics, not per-circuit).

**Which call sites can leak which pairing, directly answering the task's question:**
- **peer IP + circuit ID:** `node_loop.rs:1669, 1982, 2262`.
- **peer IP + destination:** `node_loop.rs:2152, 2318, 2456/2468` (as `upstream_from`/`reply_dest`), `2557/2559` (forwarding target).
- **peer IP + sequence:** `node_loop.rs:1466`.
- **destination + source (the general form of the above):** every `dest=...from=...` and `upstream_from=...reply_dest=...` line, i.e. `node_loop.rs:2152, 2318, 2456, 2468`.
- **peer IP + per-circuit byte count:** `daemon.rs:2803-2804`.

### 3. Root cause

There is exactly one sanctioned, safe logging primitive in this codebase —
`src/obs.rs` — and it is **not used** by any of the call sites above. `obs.rs`'s own doc
comment states the enforcement mechanism precisely: *"Every function here is a category
counter. None accepts a peer address, a circuit identifier, a packet identifier, or any
value derived from packet content. That is enforced by the signatures: the functions take
no arguments."* Its own history log documents that this exact leak pattern (`cid`, `from`,
`stored_downstream`, `upstream` in one record) was already found and fixed once, for one
event type (`backward_relay_replies`, finding D-09) — but the fix was never propagated to
the dozens of other `println!`/`eprintln!` sites doing the structurally identical thing.
`obs.rs`'s own doc comment additionally states: *"Wave 0 scope: counters and accessors
only. The structured-logging migration (backlog S-B3) replaces the remaining
`println!`/`eprintln!` call sites"* — i.e., **this exact remediation was already planned by
the codebase's own authors and never executed.**

A second module, `src/observability.rs`, defines a `TelemetryFilter` with a
`PROHIBITED_KEYS` allowlist matching CLAUDE.md's forbidden categories almost exactly — but
it has zero callers anywhere outside its own test module, so it currently provides no
protection and creates a false impression in review that outgoing telemetry is sanitized.

### 4. Existing safety controls

- `obs.rs`'s argument-free counter API (§3 above) — real, working, but narrow in scope
  (currently only 2 event categories: `backward_relay_replies`, `discards_*`).
- `observability.rs`'s `TelemetryFilter` — well-designed but entirely unused (dead code).
- `tests/regression_anchors.rs` anchor `OBS-T01`
  (`anchor_obs_t01_no_log_record_pairs_two_peers`) — the one anchor of eleven the suite
  expects to **pass** (already remediated, for the one call site `obs.rs` itself replaced).
  Its passing status is direct proof the anchor methodology (grep source for forbidden
  identifier pairs) works and could be extended to cover the remaining sites.

### 5. Proposed single safe remediation pattern

Extend `obs.rs`'s existing, already-proven pattern — **not** a new logging framework, not
`TelemetryFilter` (see rationale below) — as follows:

1. **Add new argument-free (or closed-enum-argument) counter/event functions to `obs.rs`**
   for each event category currently logged with identifiers: e.g.
   `event_replay_rejected()`, `event_session_miss()`, `event_route_insert()`,
   `event_exit_reply_oversize()`, `event_handshake_attempt(kind: HandshakeKind)` where
   `HandshakeKind` is a closed enum (`Classical`, `PqUnauth`, `PqAuth`) — mirroring the
   existing `DiscardReason` enum pattern exactly, so a caller structurally cannot smuggle an
   identifier through the argument.
2. **Replace each flagged `println!`/`eprintln!` call** with a call to the corresponding
   `obs::event_*` function, dropping the interpolated `from`/`dest`/`cid`/byte-count values
   from the message text entirely (not hashing them, not truncating them — CLAUDE.md
   explicitly forbids hashed/truncated forms too).
3. Where a *local, same-process* diagnostic is genuinely needed during development (not
   this is not being proposed as blanket policy, just an option to weigh at implementation
   time), gate any identifier-carrying `eprintln!` behind a compile-time-only
   `#[cfg(debug_assertions)]` or an explicit, loudly-named `--i-know-this-is-unsafe`-style
   opt-in flag documented as never to be enabled in production — out of scope to decide here.

### 6. Files likely to change

- `src/obs.rs` — new event functions/enums, following the existing pattern exactly (highest
  file-count of new code, but all of it mechanical and structurally incapable of accepting
  an identifier, by the same design already proven for the two existing event types).
- `src/node_loop.rs` — ~20 call sites, each a one-line swap from `println!/eprintln!(...)`
  to an `obs::event_*()` call.
- `src/daemon.rs` — 1 call site (`:2803-2804`).
- Possibly `src/metrics.rs`/`src/node_monitor.rs` if the new counters should also be
  Prometheus-exposed (mirroring `obs.rs::render_prometheus`) — a scope decision for
  implementation time, not required for the core fix.

### 7. Tests required

- Extend `tests/regression_anchors.rs`'s methodology (the same `read_src(...).contains(...)`
  pattern already used for `OBS-T01`) with new anchors, one per remediated file, asserting
  the file no longer contains `from=`, `dest=`, `cid=`, `upstream=`, or `stored_downstream`
  in combination with a `println!`/`eprintln!` call.
- Unit tests on the new `obs::event_*` functions mirroring the existing
  `backward_relay_event_takes_no_identifier`/`prometheus_output_carries_no_prohibited_label`
  tests — assert the function signatures structurally cannot accept identifier-shaped
  arguments (the type system already enforces this; the test documents the constraint, per
  `obs.rs`'s own existing comment on that point).
- The CI telemetry-hygiene grep gap (§3, and independent audit §19/§24) should be
  separately tracked — merging `version2/phase-08-wave0/CI_ADDITIONS.yml`'s intent into
  `.github/workflows/ci.yml` (broadened to match CLAUDE.md's full forbidden-field list, not
  just its narrower drafted regex) — as a CI-infrastructure task, not a source-code test.

### 8. Regression risks

- Low for the log-line replacements themselves — removing interpolated values from a
  diagnostic message does not change control flow, only what's printed.
- Operational: operators who currently rely on these `println!`/`eprintln!` lines for manual
  debugging (e.g., matching a specific peer's connection issue) will lose that visibility
  and need to rely on the coarser counters instead — an intentional trade-off (that's the
  entire point of a privacy-preserving mixnet's operational posture), but worth flagging
  explicitly to operators before rollout.
- `TelemetryFilter`/`observability.rs` should **not** be the chosen mechanism (see rationale
  in the next section) — using it instead of extending `obs.rs` would be a larger, riskier
  change for no compensating benefit.

### 9. Rollback plan

Each call-site swap is independently revertible (restores the original `println!`/
`eprintln!` line). No persisted state, schema, or protocol format is touched.

### 10. Dependencies

None on Critical 1 or Critical 3.

### 11. Should `TelemetryFilter`/`observability.rs` be used, or is a dedicated API required?

**`obs.rs`'s existing pattern should be extended; `TelemetryFilter` should not be used for
this purpose.** Reasoning:

- `TelemetryFilter::validate_telemetry_payload` is a **runtime string-scanning filter** —
  it takes an already-assembled record and checks whether its keys match a
  `PROHIBITED_KEYS` denylist. This is strictly weaker than `obs.rs`'s approach: a denylist
  can miss a key it wasn't told about, and — as the independent audit already found for
  `zdil/privacy_filter.rs`'s analogous situation — a filter that sits *after* identifier-shaped
  data is already in hand is one accidental bypass away from leaking it anyway. `obs.rs`'s
  argument-free function signatures make the leak **structurally impossible at the call
  site**, not merely checked-for after assembly.
- `TelemetryFilter` is designed around `RelayTelemetryRecord`, a structured record type
  intended for the ZDIL-adjacent telemetry pipeline (per its own module framing,
  "§15/ADR-0017") — a different, currently-unwired subsystem (independent audit §13, §19).
  Routing ordinary operational `println!`/`eprintln!` diagnostics through it would either
  require constructing throwaway `RelayTelemetryRecord`s for pure log lines (awkward,
  indirect) or blur the line between "operational log" and "ZDIL telemetry input" in a way
  that risks *this* fix accidentally becoming ZDIL-wiring work — explicitly out of scope
  per this session's instructions.
- `obs.rs` is already the codebase's own stated, in-progress plan for this exact problem
  (the "backlog S-B3" comment, §3 above) — extending it is the smaller, more consistent,
  more clearly-scoped change, and it already has a working regression-anchor test
  (`OBS-T01`) proving the pattern is enforceable and testable.

**Classification: SECURITY FIX.** (The call-site swaps themselves, once the pattern is
approved, are individually close to mechanical — but the design decision of "extend obs.rs,
not TelemetryFilter" and the resulting new enum/API surface make this a security-relevant
design change, not a pure mechanical fix, and it should not be bundled into R0.)

---

## Critical 3 — V3 Runtime Selection

### 1. Critical finding

An operator or user requesting L3/L4 ("maximum privacy") cannot actually get a V3 circuit
for their primary path under normal operation. Three independent, compounding gates force
the legacy pre-V3 path instead, and a fourth piece of code — the one function that would
close all three gates by failing closed rather than downgrading — is fully implemented but
has zero callers anywhere in the repository.

### 2. Exact runtime call graph / why each gate exists

**Gate 1 — L3/L4 primary circuit is TLS-forced, never V3:**
```
daemon.rs:1970:
  let use_tls = (zero_cfg.use_real_tls || level_u8 >= 3) && idx == 0;
        │
        ├─ true  → build_one_circuit_tls(...)   (daemon.rs:4208) — zero references to
        │           handshake_runtime/client_handshake_v3/ml_kem_768/WirePacketType;
        │           explicitly constructs CircuitCore { v3_sessions: None, v3_ready: false }
        └─ false → build_one_circuit(...)         (daemon.rs:3737) — the one function that
                    *can* negotiate V3, per-hop, IF that hop's descriptor has ml_kem_768
```
`idx == 0` is circuit index 0 of the 3 multipath circuits built per connection — i.e. this
is not a rare edge case, it is **the first, and one of the three round-robin destinations
for real traffic, every time** `level_u8 >= 3` or `use_real_tls` is set.

**Gate 2 — DHT-mode discovery can never produce a V3-capable hop:**
```
daemon.rs:1668: if level_u8 >= 3 { ...DHT-mode bootstrap... }
        │
        ▼
node_ads.rs:45-55 struct NodeAd { signing_pk, x25519_pk, address, role, timestamp, ttl,
                                    signature, pq_routing_supported }
        │            (no ml_kem_768 field of any kind)
        ▼
node_ads.rs: to_remote_node() → hardcodes ml_kem_768: String::new() on the resulting RemoteNode
        │
        ▼
daemon.rs:3784: let use_v3 = !hop.ml_kem_768.is_empty();   →  always false for a DHT-sourced hop
```

**Gate 3 — a persisted guard set loses `ml_kem_768` at the exact point it's converted back
into a usable hop, every time:**
```
guard.rs:95-131 struct GuardSetMember { address, public_key, node_type, fingerprint,
                                          family, network_attribution, chosen_at,
                                          last_seen, role, settle_until }
        │            (no ml_kem_768 field — self-documented in-source: "GuardSetMember has
        │             no ml_kem_768 field (F-032 didn't extend it — only RemoteNode/HopInfo)",
        │             guard.rs:142-144)
        ▼
guard.rs::GuardSetMember::to_hop()            (guard.rs:134-148)   → ml_kem_768: String::new()
path_selection.rs::guard_member_to_remote_node (path_selection.rs:550-568) → ml_kem_768: String::new()
        │
        ▼
directory.rs:617-627 select_path() uses a PERSISTED GuardSet (crate::guard::load_set())
        whenever one exists — the normal steady state for any L2+ user after their first
        circuit
        ▼
daemon.rs:3784: let use_v3 = !hop.ml_kem_768.is_empty();   →  always false for the guard hop
        specifically — the single most sensitive hop (the one that learns the client's real
        IP)
```

**Gate 4 (the fix that already exists but is never called):**
```
daemon.rs:4111  pub async fn build_one_circuit_v3(path, rep, needs_stun) -> Result<CircuitCore, String>
   — same call signature as build_one_circuit; unconditionally sets v3_ready: true on
     success; fails closed (returns Err, no downgrade) on ANY per-hop V3 handshake error
     (daemon.rs:4180, "FAIL CLOSED: V3 handshake failure MUST NOT automatically fall back to V2")
   — grep -rn "build_one_circuit_v3" src/ tests/ tools/ fuzz/ examples/ → ZERO callers
     anywhere outside its own definition
```

### 3. Root cause

Three independent data-shape gaps (`NodeAd` and `GuardSetMember` both lack the field that
`daemon.rs`'s per-hop V3 opt-in test (`!hop.ml_kem_768.is_empty()`) checks) plus one
control-flow gap (`build_one_circuit_tls` never attempts V3 at all, unconditionally, for
circuit index 0 whenever `level_u8 >= 3`) all funnel into the same downstream decision — and
the one function that was specifically written to guarantee V3-or-nothing
(`build_one_circuit_v3`) was never plugged into any of the three call sites that currently
call `build_one_circuit`/`build_one_circuit_tls` instead. This has the signature of
incomplete integration work (a V3-strict builder was finished, but the switch-over from the
hybrid/legacy builder was never done) rather than a deliberate design choice — nothing in
any ADR states that L3/L4 should intentionally prefer the legacy handshake.

### 4. Existing safety controls

- `build_one_circuit_v3` itself **is** the safety control — fully implemented, fails closed,
  just not wired to any caller.
- The `dev-fixtures` double-gate pattern (`Cargo.toml`'s `dev-fixtures` feature +
  `ZERO_DEV_DIRAUTH` env var, both required, confirmed correctly enforced by both R0's
  checkpoint and the original audit) is a useful **precedent** for how this codebase
  successfully gates a should-never-happen-in-production path — the same double-gate shape
  (a config/level condition AND an explicit opt-in) could inform how a "V3-required" switch
  is exposed safely, without itself being the mechanism.
- `no_ml_kem_768_in_consensus_yields_empty_not_garbage` (`directory.rs:1324`) — an existing
  regression test confirming the codebase already treats an empty `ml_kem_768` as a
  deliberate, tested, "normal" state for consensus-sourced hops — i.e., any remediation here
  must not break that legitimate case (a relay that genuinely hasn't published PQ keys yet
  should still be usable for *non-V3-required* circuits); the fix should change *only* what
  happens when V3 is specifically requested/required, not consensus parsing itself.

### 5. Smallest safe path to making an explicitly-V3-required circuit actually select the V3 builder

This is the narrowest framing available: not "make V3 the only path" (a network-wide,
consensus-wide rollout question far beyond a minimal fix), but "make an explicit
V3-required request actually get V3-or-fail, instead of getting V3-or-silently-legacy."

Proposed shape (design only, not implemented):

1. **Introduce an explicit `require_v3: bool` decision point** at the one place all three
   circuit-build call sites currently branch (`daemon.rs:1970`'s `use_tls` computation and
   its twin decision inside `build_one_circuit`). When true, call `build_one_circuit_v3`
   instead of `build_one_circuit`/`build_one_circuit_tls` — no other branching logic needs
   to change, since `build_one_circuit_v3` already has the same call signature.
2. **Populate `ml_kem_768` through the two currently-lossy conversion points** so a
   V3-required request has real candidate hops to use:
   - `NodeAd` (`node_ads.rs:45-55`) needs an `ml_kem_768` field added, populated at
     advertisement-creation time and threaded through `to_remote_node()`. This is a wire/
     descriptor-format change to the DHT advertisement — needs its own compatibility
     consideration (old-format ads from not-yet-upgraded relays) before implementation.
   - `GuardSetMember` (`guard.rs:95-131`) needs the same field added and populated at
     guard-set-construction time from the source `RemoteNode` (mirroring exactly how
     `family`/`network_attribution` are already carried through, per the existing code
     comments at `guard.rs:100-108`) — this is a **persisted state** schema change (guard
     sets are saved to disk); needs a migration/compatibility plan for already-persisted
     guard sets that predate the field (likely: treat missing field as empty via
     `#[serde(default)]`, matching the existing pattern for `family`/`network_attribution`
     on the same struct, and simply exclude such stale-persisted guards from V3-required
     selection until they're refreshed).
3. **Do not change `build_one_circuit`'s own behavior** (its per-hop hybrid opt-in is a
   reasonable, intentional design for the *non-V3-required* case — a mixed V3/legacy circuit
   is arguably fine when V3 wasn't specifically demanded) — this proposal only adds a new,
   explicit "and if V3 was demanded, use the strict builder with real V3-capable hops"
   branch, it does not remove or alter the existing best-effort path.

**Which parts are mechanical vs. which need a decision:**
- Wiring `build_one_circuit_v3` into a caller once a `require_v3` signal exists: mechanical
  (the function is already correct and complete).
- **What produces the `require_v3` signal in the first place** (a new privacy-level
  semantic? a separate CLI flag? should L3/L4 *become* `require_v3=true` by definition, which
  would be a behavior change to what those levels mean today?) is a genuine product/protocol
  decision, not inferable from existing code or ADRs.
- Adding `ml_kem_768` to `NodeAd` and `GuardSetMember` are each, independently, small,
  well-precedented schema additions — but persisted-state and wire-advertisement format
  changes are exactly the category CLAUDE.md's Rule 2 ("No spec/ change without an ADR")
  and general engineering caution both flag as needing explicit review, not a silent patch.

### 6. Files likely to change

- `src/daemon.rs` — new decision point near `:1970` and inside `build_one_circuit`'s
  per-caller sites (`:1992`, health-monitor call at `:679`); wiring in `build_one_circuit_v3`.
- `src/node_ads.rs` — `NodeAd` struct + `to_remote_node()`.
- `src/guard.rs` — `GuardSetMember` struct + `to_hop()`.
- `src/path_selection.rs` — `guard_member_to_remote_node()` (the second conversion site with
  the same hardcoded gap).
- `src/directory.rs` — wherever `NodeAd`/DHT-sourced records are validated/parsed (to
  confirm the new field round-trips through consensus-independent DHT discovery correctly).
- Likely a new/updated ADR for the DHT advertisement format change and the guard-set
  persisted-schema change specifically (not created in this planning pass, per instructions,
  but flagged as needed before implementation, per CLAUDE.md Rule 2).

### 7. Tests required

- A test confirming a `require_v3=true` circuit build against a hop with real `ml_kem_768`
  succeeds via `build_one_circuit_v3` and never touches `sphinx.rs`/legacy handshake code
  paths (extending the existing, narrower "V3 isolation proof" pattern from
  `docs/migration/V3_LEGACY_RUNTIME_RETIREMENT_AUDIT.md` to actually cover this new call
  site).
- A test confirming a `require_v3=true` circuit build against a hop **lacking**
  `ml_kem_768` fails closed (returns `Err`, no legacy fallback, no partial circuit).
- A guard-set persistence round-trip test: an old-format (no `ml_kem_768`) persisted guard
  set loads correctly (via `#[serde(default)]`) and is correctly excluded from
  V3-required selection until refreshed with real V3 key material.
- A DHT `NodeAd` round-trip test: signature verification and serialization still work with
  the new field present, and an old-format ad (pre-upgrade relay) is handled per whatever
  compatibility decision is made in §5, item 2.

### 8. Regression risks

- **Highest risk in this plan**: the guard-set and DHT-advertisement schema changes are the
  only persisted-state/wire-format changes among all three Critical findings. A mistake here
  risks either breaking existing persisted guard sets for all users, or (worse) a signature
  or parsing incompatibility that breaks DHT discovery network-wide.
- Lower risk: wiring `build_one_circuit_v3` into a new, explicit, opt-in code path does not
  touch any *existing* call site's behavior (per §5 item 3, `build_one_circuit`'s current
  hybrid behavior is preserved unchanged) — so the blast radius of the wiring step itself,
  in isolation, is small.

### 9. Rollback plan

- The `require_v3` wiring step is independently revertible (remove the new branch,
  `build_one_circuit_v3` returns to its current zero-caller state).
- The schema additions (`ml_kem_768` on `NodeAd`/`GuardSetMember`) are harder to cleanly
  roll back once real-world persisted state or DHT ads exist with the new field populated —
  this is exactly why §5 recommends `#[serde(default)]`-style additive, backward-compatible
  field additions rather than any breaking schema change, so a rollback simply means the
  field is ignored again, not that persisted data becomes unreadable.

### 10. Dependencies

- Independent of Critical 1 and Critical 2.
- Internally sequenced: the `ml_kem_768` schema additions (item 2) should land and be
  observed in production for at least one guard-rotation/DHT-refresh cycle **before** the
  `require_v3` wiring (item 1) is turned on for real users — otherwise a freshly-enabled
  V3-required mode would fail closed for nearly everyone (no hop yet carries the new field),
  which is safe (fails closed, not silently) but operationally unusable at launch.

### 11. R0 or later phase?

**Later phase, and split across two different classifications** (this finding is not
uniform in risk, unlike Critical 1 and Critical 2):

- Wiring `build_one_circuit_v3` into a new, explicit, opt-in `require_v3` branch, once that
  signal exists: **RUNTIME INTEGRATION** — mechanically small, uses only already-correct,
  already-implemented code, but is unambiguously a runtime behavior addition (a new code
  path becomes reachable), so it does not belong in R0 either.
- Deciding what produces the `require_v3` signal (does L3/L4 redefinition, a new CLI flag,
  a new consensus parameter?), and the `NodeAd`/`GuardSetMember` schema/wire-format changes:
  **ARCHITECTURAL DECISION REQUIRED** — these need an ADR (per CLAUDE.md Rule 2, since
  `NodeAd` is a DHT wire-advertisement format) and explicit product/protocol sign-off before
  any implementation, given the persisted-state and network-wide-compatibility stakes
  identified in §8.

---

## Summary Classification Table

| Finding | Component | Classification |
|---|---|:---:|
| Critical 1 | Remove `0x31`→`0x30` silent fallback on missing/expired cert | SECURITY FIX |
| Critical 1 | Introduce a minimum-handshake-tier policy (accept/require `0x31` only) | ARCHITECTURAL DECISION REQUIRED |
| Critical 2 | Extend `obs.rs`'s argument-free event pattern to replace identifier-carrying log lines | SECURITY FIX |
| Critical 2 | Merge/broaden the drafted CI telemetry-hygiene grep into `.github/workflows/ci.yml` | SAFE MECHANICAL (CI config, not source) |
| Critical 3 | Wire `build_one_circuit_v3` behind a new, explicit `require_v3` signal | RUNTIME INTEGRATION |
| Critical 3 | Add `ml_kem_768` to `NodeAd` (DHT wire format) and `GuardSetMember` (persisted schema); decide what sets `require_v3` | ARCHITECTURAL DECISION REQUIRED |

No item in this table is classified **SAFE MECHANICAL** at the source-code level — every
proposed source change in this plan alters observable runtime behavior (what a peer can
negotiate, what gets logged, which handshake a circuit uses), which is precisely why none of
it was implemented during this planning pass and why the plan recommends each be scheduled
into its own reviewed phase rather than folded into R0.

**This is planning only. No code was modified.**
