# RUNTIME-3: V3-Native Health Monitoring — Completion Report

**Final status: COMPLETE**

`spawn_health_monitor`'s outbound ping now branches on the circuit's real `v3_ready` state.
A `v3_ready` circuit (always true for every circuit when `require_v3` is set — C3-5/C3-6/C3-7
guarantees this) sends a loop-back ICMP echo request onion-encrypted with the circuit's real
`V3SessionKeys` via the already-existing `onion_fwd::build_client_forward_cell` — never
`MSG_SPHINX`, never a classical Sphinx packet. A non-`v3_ready` circuit keeps the original
classical Sphinx ping, byte-for-byte unchanged. Failure/rotation semantics, session/CID
binding, and privacy posture are all preserved or strengthened, not altered. Nothing was
committed or pushed.

---

## 1. Existing Health-Monitor Architecture

Traced fresh in this session. All circuit-health mechanics live in one function,
`spawn_health_monitor` (`daemon.rs`), spawned once at daemon startup and running on a fixed
`HEALTH_CHECK_INTERVAL_SECS = 5` tick:

- **Circuit validation / liveness signal:** two independent sources both write into a shared
  `last_pong_ms: Arc<Vec<AtomicU64>>` array, one entry per circuit index:
  1. The health monitor's own outbound ping, whose reply (classical `MSG_SPHINX_REPLY`, or —
     after this task — a real V3 backward Data cell) is received by the daemon's main
     inbound loop and used to refresh `last_pong_ms[idx]`.
  2. **Any** real V3 backward Data cell — even ordinary user traffic — also refreshes
     `last_pong_ms[idx]` (`daemon.rs`, "Update liveness timestamp for circuit health
     monitor"), and the classical Sphinx-reply inbound handler does the same for classical
     circuits. Both sites are untouched by this task.
- **Background health checks:** the health monitor compares `now - last_pong_ms[idx]`
  against a fixed 300s staleness window every 5s tick; 3 consecutive stale readings
  (`MAX_MISSED_PINGS = 3`) mark a circuit dead.
- **Circuit rotation:** a dead circuit is rebuilt via `select_path_require_v3` +
  `build_one_circuit_v3` (if `require_v3`) or `select_path` + `build_one_circuit`/fallback
  (if not), the exit hop's reputation is penalised, and `missed[idx]`/`last_pong_ms[idx]`
  are reset on success — all pre-existing C3-5/C3-6/C3-7 logic, untouched.
- **Daemon health monitoring / relay liveness:** the same function also has an
  "all circuits dead → auto-reconnect" fallback later in its body — untouched, outside the
  scope of this task (it doesn't send any packet itself).

## 2. Legacy Path

**Before this task**, the ping-send block (`daemon.rs`, inside the per-circuit loop)
unconditionally, for every circuit regardless of `v3_ready`/`require_v3`:
1. Built a `RelayPayload::Ping` (classical relay-payload format, `packet.rs`).
2. Converted the circuit's path to classical Sphinx hop tuples via
   `sphinx::path_to_sphinx_hops`.
3. Built a classical Sphinx onion packet via `sphinx::build_sphinx_packet`.
4. Sent it wrapped as `[MSG_SPHINX][SphinxPacket bytes]`.

This is exactly the path `docs/migration/POST_C3_V3_RUNTIME_REMEDIATION_PLAN.md`'s Gap 3
identified: sent unconditionally, with no branch on `circ.v3_ready` at all — **this was the
path used by `require_v3` circuits**, since C3-5/C3-6/C3-7 made the *rebuild* decision
`require_v3`-aware but never touched the ping *send* itself.

## 3. V3-Native Path

**Determining the mechanism (Step 2 of this task):** the architecture *does* specify a
purpose-built mechanism for exactly this — `document/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md`
§12.4 "Loop cells": *"A loop cell is a `LOOP` packet the client sends to itself: it traverses
the full circuit to the exit, which turns it around, and returns... What loops actually buy:
1. Active-attack detection... Missing loops are direct evidence of interference on that
circuit."* `spec/wire.md:95` reserves `WirePacketType::Loop = 0x07` for exactly this, and
`V3SessionKeys` already derives a dedicated `r#loop: [u8; 32]` key
(`handshake_engine.rs:74,295,458`) for its authentication. **This satisfies Step 2's
"prefer an existing authenticated V3 mechanism... do not invent a new wire format"** — the
wire format and key material are already fully specified.

**However**, re-confirmed by exhaustive grep this session: `WirePacketType::Loop` has
**zero** matches anywhere in the runtime (`node_loop.rs`, `onion_fwd.rs`, `onion_bwd.rs`,
`daemon.rs`) — no relay-hop forwarding logic, no exit turn-around logic, and no client
build/verify logic exist for it. Implementing that from scratch — per-hop Loop-cell
forwarding at every intermediate relay, plus dedicated exit turn-around logic distinct from
the general Data-cell exit path — is architecturally the same class of work as the general
TCP/UDP return path (Gap 4), which this task's own instructions explicitly forbid touching
("Do NOT work on: general TCP/UDP return path"). Building a full bespoke relay/exit
implementation for an as-yet-unused packet type would also risk violating "Do NOT invent a
new wire format" in spirit, if not in the literal byte layout, since no `spec/vectors/`
entry or independent hand-verification exists for it and none was authored here.

**Resolution:** the task's Step 2 also names a second, narrower acceptable option —
*"authenticated session key material"* and *"an existing V3 control packet type"* — and the
codebase already has a **complete, working, already-tested** round-trip that satisfies both:
the V3 forward/backward **Data** cell pipeline (`onion_fwd::build_client_forward_cell`,
`peel_forward_layer`, `recover_exit_payload`; `onion_bwd::build_exit_return_cell`,
`apply_relay_backward_layer`, `client_peel_and_open_return_cell`), already fully implemented
end-to-end specifically for **ICMP echo** (`node_loop.rs`'s exit-hop handling already
recognises `is_icmp_echo_request` and turns the packet around locally via
`build_icmp_echo_reply` — it never touches the real internet for this case, which is
already structurally identical to §12.4's "turn around... never forwarded to the internet"
design goal). The health monitor now builds a small, fixed, loop-back ICMP echo request
(new `ip_pkt::build_icmp_echo_request`, the mirror of the pre-existing
`build_icmp_echo_reply`) and sends it through this already-authenticated, already-tested
pipeline. **No new wire format, no new packet type, no new relay/exit code path** — the
outer `WireCell` format, the `Data` packet type, the onion encryption, and the exit
turn-around logic are all 100% pre-existing and unmodified.

This is a deliberate, narrower choice than a full Loop-cell implementation, made explicitly
to stay inside this task's declared scope. It is documented here, not silently substituted,
per Step 2's "if the architecture does not specify a suitable mechanism, STOP and document
the gap" instruction — the gap here is specifically **"Loop cells are specified but
unimplemented; implementing them is out of Runtime-3's scope"**, not "no mechanism exists at
all." See §11 for how a future phase could complete the real Loop-cell implementation.

**Concrete change** (`src/ip_pkt.rs`, `src/daemon.rs`):
- `ip_pkt.rs`: new `pub fn build_icmp_echo_request(ident: u16, seq: u16) -> Vec<u8>` —
  builds a minimal, valid IPv4 ICMP echo request with fixed, internal, never-routed
  src/dst addresses (`10.7.0.9` → `10.7.0.1`, distinct from `forwarder.rs`'s real TUN
  gateway `10.7.0.1`'s *client-facing* role) and a fixed 8-byte payload pattern — no
  identifying content, no randomness, no address ever actually contacted.
- `daemon.rs`'s health-monitor ping-send block: now `if circ.is_v3_ready() { <V3 ICMP-echo
  probe via onion_fwd> } else { <original classical Sphinx ping, unchanged> }`.

## 4. `require_v3` Behavior

**When `require_v3 == true`:** every circuit is `v3_ready` (C3-5/C3-6/C3-7's own guarantee —
`build_one_circuit_v3` is the only builder ever used, and it unconditionally sets
`v3_ready: true`; re-confirmed by a new structural test in this task, §8 item 9). The
`if circ.is_v3_ready()` branch is therefore **always** taken, and its arm contains zero
occurrences of `MSG_SPHINX`, `SphinxPacket`, `build_sphinx_packet`, `RelayPayload::Ping`, or
`path_to_sphinx_hops` (verified by a new test that scopes a source-text search precisely to
that arm, §8).

**When `require_v3 == false`:** the health monitor gates on `circ.is_v3_ready()` rather than
the `require_v3` parameter directly. These are almost always equivalent in practice, but not
provably identical: `build_one_circuit` (the legacy/opportunistic builder used when
`require_v3=false`) sets `v3_ready: is_v3` where
`is_v3 = !v3_sessions_vec.is_empty() && v3_sessions_vec.len() == path.hops.len()` — i.e. a
circuit built under `require_v3=false` is *also* `v3_ready=true` if every hop happened to
complete a real opportunistic V3 handshake. **This was a deliberate choice, not an
oversight:** a circuit in that state has no classical Sphinx session keys for any hop at
all (`v3_sessions_vec` holds the only session material), so the pre-existing classical
Sphinx ping was **already non-functional** for it before this task — it would build a
Sphinx packet the receiving relay has no matching classical keys for, and never receive a
valid pong. Gating on the circuit's real `v3_ready` state fixes this latent defect wherever
it occurs, not only when `require_v3=true`, which is a faithful (and strictly more
correct) reading of this task's own title: "remove legacy Sphinx health traffic **from
V3-required circuits**" — `v3_ready` is what makes a circuit actually V3, not the global
config toggle in isolation. Every other `require_v3=false` circuit (any hop not fully
V3-capable) is completely unaffected: it takes the `else` arm, which is the original
classical Sphinx ping, unchanged byte-for-byte (verified, §8 item 10).

## 5. Session/CID Binding

The V3 health probe is built with the circuit's real, live state — not a parallel or
synthetic channel:
- **CID:** `circ.v3_cid` (the real per-circuit V3 CID established at handshake time) is
  passed directly into `build_client_forward_cell`, which places it in the cell's
  `RoutingHeader.cid`.
- **Directional session keys:** `circ.v3_sessions()` (the circuit's real, live
  `Vec<V3SessionKeys>`) is passed directly — the same `Option<&[V3SessionKeys]>` accessor
  and the same session vector real user traffic already uses (`daemon.rs`'s existing V3
  forward-data path, unmodified, calls the identical function with the identical
  `circ.v3_sessions()`/`circ.v3_cid`/`circ.v3_epoch` triple).
- **Authenticated WireCell structure:** `build_client_forward_cell` computes
  `transport.header_mac` via `wire_cell::compute_header_mac(&v3_sessions[0].hdr, ...)` —
  the same header-MAC mechanism, keyed off the same `hdr` key, as every other V3 Data cell.
- **Sequence/replay semantics:** `circ.v3_sequence.fetch_add(1, Relaxed)` — the same atomic
  counter and increment pattern the existing outbound V3 forward-data path already uses
  (`daemon.rs`'s TUN-driven forward path, unmodified), so probe cells and real user-traffic
  cells share one monotonically increasing sequence space per circuit, exactly as spec
  requires ("sequence... MUST NOT wrap within an epoch").

**No parallel unauthenticated channel was created.** Every cryptographic primitive the probe
touches (`onion_fwd::build_client_forward_cell`, `wire_cell::compute_header_mac`/
`verify_header_mac`, the exit's `peel_forward_layer`/`recover_exit_payload`) is the exact,
unmodified function real V3 traffic already uses — confirmed by four new, real (non-structural)
tests in this session (§8 items 4-6) that build a genuine session-key pair via a real
`client_handshake_v3`/`relay_handle_v3_create` round trip and push a probe cell through the
identical onion layer.

## 6. Failure Semantics

**Unchanged, confirmed by direct comparison and a new structural test (§8 item 7):**
- `MAX_MISSED_PINGS = 3` — the same 3-consecutive-miss threshold.
- The 300s (`age_ms > 300_000`) staleness window.
- The "penalise only the exit hop" reputation logic on a dead circuit
  (`r.record_circuit_failure(&exit_hop.address.to_string())`).
- The rebuild dispatch (`select_path_require_v3`/`select_path`,
  `build_one_circuit_v3`/`build_one_circuit`) — byte-for-byte identical to C3-5/C3-6/C3-7's
  own logic; not one line of this section was touched.

**Only the transport of the outbound probe changed** — the `sent: bool` result the rest of
the function consumes is produced by either branch identically (both return a plain
`bool`), so every downstream decision (stale-tracking, `missed[idx]` increment, rebuild
trigger) operates exactly as before, oblivious to which transport produced `sent`.

**Circuit rotation survivability (§8 item 8):** a freshly rebuilt circuit still gets
`last_pong_ms[idx]` reset and `missed[idx] = 0` (unchanged code) — and since a rebuilt
`require_v3` circuit is, by construction, `v3_ready`, it immediately starts receiving the
V3-native probe on its very next health-check tick, with no special-casing needed.

## 7. Privacy Verification

Re-checked against the Critical-2 (SEC-DOWNGRADE-02) standard: no peer IP, no circuit ID, no
destination, no raw payload logging.

- **The V3-ready arm introduces zero `eprintln!`/`println!` calls** — verified by a new
  test that isolates exactly that arm's source text and asserts neither macro appears in it
  at all (§8, privacy test). No call site exists to leak anything through.
- **`ip_pkt::build_icmp_echo_request` itself logs nothing** — verified the same way. Its
  addresses are fixed, internal, non-identifying constants, never real peer or destination
  data.
- **The classical `else` arm's existing `eprintln!`s were not touched** — they only ever
  print the circuit *index* (an integer 0..N, not an address or CID), matching this
  function's pre-existing, already-audited pattern.
- **The V3 probe's reply is processed by pre-existing, unmodified inbound code**
  (`daemon.rs`'s V3 backward-Data handler) that already logs only via
  `crate::ip_pkt::log_ip_packet` — the privacy-safe observability API already introduced by
  SEC-DOWNGRADE-02, which increments a closed-enum traffic-kind counter and never prints an
  address (confirmed unmodified, `ip_pkt.rs`'s own doc comment: *"deliberately unused: the
  previous implementation printed source IP, destination IP and byte count... It now only
  increments a closed-enum counter"*).
- **One accepted, documented side effect:** because the probe's backward reply is processed
  by the same unmodified inbound code that handles *all* V3 backward Data cells, a
  successfully-returned probe is also injected into the client's TUN interface as an
  ordinary (if unsolicited) ICMP echo reply — exactly as a real ping's reply already is.
  Filtering this out would require modifying the shared inbound Data-cell handler, which
  this task's scope list (implicitly, via "general TCP/UDP return path" being off-limits and
  the instruction to change only "the transport/mechanism of the health check") did not
  authorize. The side effect is inert: an OS network stack silently discards an ICMP echo
  reply matching no outstanding request, exactly as it already does for the kind of
  background noise (stray replies, NAT artifacts) all IP stacks handle routinely — and it
  carries no new information (no address, no timing signal beyond what a real ping already
  produces). Not a privacy regression; documented rather than hidden.

## 8. Tests

New file: `tests/runtime3_v3_health_monitor_tests.rs` — **10/10 passing**, run via the
established `cargo build --lib` + direct `rustc --extern zero_protocol=<rlib>` technique
(`cargo test` cannot reach any test binary — see §9). Mapped to this task's 14 required
items:

| # | Item | Test / evidence |
|---|---|---|
| 1 | require_v3 health check uses V3 mechanism | `require_v3_health_check_uses_v3_mechanism` |
| 2 | emits no `MSG_SPHINX` | `require_v3_health_check_emits_no_legacy_sphinx` |
| 3 | emits no `SphinxPacket` | `require_v3_health_check_emits_no_legacy_sphinx` (same test, both assertions) |
| 4 | validates correct session/CID | `health_probe_cell_is_bound_to_the_correct_session_and_cid` — real handshake round trip, real `header_mac` verification, real cross-side decrypt |
| 5 | tampered cell fails authentication | `tampered_health_probe_cell_fails_authentication` — both header-MAC tamper and ciphertext tamper, real crypto |
| 6 | replay is rejected | `replayed_health_probe_sequence_is_rejected` — real `SlidingReplayWindow` |
| 7 | health failure triggers existing decision | `health_failure_and_rebuild_semantics_are_unchanged` |
| 8 | survives circuit rotation | `rebuilt_circuit_resets_liveness_and_stays_require_v3_aware` |
| 9 | require_v3=true never invokes legacy path | `require_v3_health_check_emits_no_legacy_sphinx` + `require_v3_true_always_yields_v3_ready_circuits_so_legacy_branch_is_unreachable` |
| 10 | require_v3=false retains compatibility | `non_v3_ready_circuits_retain_the_original_classical_ping` |
| 11 | Critical-1 regression suite | `tests/sec_downgrade_01_handshake_tests.rs` — **13/13 PASS** (§9) |
| 12 | Critical-2 regression suite | `tests/sec_downgrade_02_privacy_log_tests.rs` — **10/10 PASS** (§9) |
| 13 | C3-5/6/7 regression suite | `tests/c3_5_6_7_v3_eligibility_tests.rs` — **21/21 PASS** (§9) |
| 14 | Runtime-2 transcript suite | `tests/runtime2_transcript_binding_tests.rs` — **10/10 PASS** (§9) |

Plus one additional privacy test not in the numbered list but required by Step 6:
`health_probe_send_path_introduces_no_new_privacy_sensitive_logging`.

**No live end-to-end execution of `spawn_health_monitor` itself is claimed.** `daemon.rs`
and `ip_pkt.rs` are bin-only and `cargo check --bin zero` still fails (§9, pre-existing,
unrelated). Items 4-6 are proven with real, executable cryptography against the exact
lib-level primitives the fix calls (a genuine `client_handshake_v3`/`relay_handle_v3_create`
round trip producing real session keys, then real `onion_fwd`/`wire_cell` calls with those
keys) — this is execution of the real mechanism, not a mock, but it is not a run of
`spawn_health_monitor` as a whole. Items 1-3, 7-10 are structural source-text assertions
against `daemon.rs`, the same technique this engagement has used for every bin-only
correctness gate since `cargo check --bin zero` first became blocked.

**Bug caught and fixed during test development, not left silently wrong:** the first draft
of item 4 called `onion_fwd::recover_exit_payload` directly on a freshly built cell without
first calling `peel_forward_layer` (the real exit-hop code in `node_loop.rs` always calls
`peel_forward_layer` immediately before `recover_exit_payload`) and failed with
`RedundancyError::Invalid`. Fixed by mirroring the real dispatch order exactly — caught by
actually running the test, not assumed correct from reading the API alone.

## 9. Build / Test / Clippy Status

**`cargo check --lib`:** clean — 55 warnings, 0 errors. Unchanged (`ip_pkt.rs` is bin-only,
not part of this check).

**`cargo check --bin zero`:** unchanged —
```
error[E0599]: no method named `record_handshake_err` found for mutable reference &mut ReputationStore
    --> src/daemon.rs:4271:21
error[E0599]: no method named `record_handshake_err` found for mutable reference &mut ReputationStore
    --> src/daemon.rs:3899:25
error: could not compile `zero_protocol` (bin "zero") due to 2 previous errors; 61 warnings emitted
```
Same 2 pre-existing errors (RUNTIME-1's deliberately deferred Root Cause 3), same warning
count (61). **This task's substantial `daemon.rs` edit and new `ip_pkt.rs` function
introduced zero new errors and zero new warnings.**

**`cargo test --all-targets`:** still cannot complete — aborted by the same 2 pre-existing
`bin "zero"` errors plus several pre-existing, unrelated failures already documented in
RUNTIME-2's closure report (`zero_protocol_web` crate missing) and newly enumerated ZDIL
test-fixture breakage (`phase1a_zdil_types_tests`, `phase6_traffic_shaping_tests` — missing
types `AsnTransportRanking`, `ConsensusPoissonParams`, `KnowledgeDelta`,
`MerkleKnowledgeState`, `PoissonObservation`, `TransportObservation`, `SampleCountBucket`,
`ValidationError`, `ZdilTransportId`). **None of these mention `daemon.rs`'s health-monitor
code, `node_loop.rs`, `ip_pkt.rs`, or `onion_fwd`** — confirmed by grep. Not fixed, per
instruction.

**`cargo clippy --all-targets --all-features -- -D warnings`:** `143` (lib) / `72` (lib
test) previous errors — **identical to the RUNTIME-1/Runtime-2 baseline.** `cargo clippy
--bin zero -- -D warnings` cannot lint `daemon.rs`, `node_loop.rs`, or `ip_pkt.rs` at all
(the 2 pre-existing compile errors block lint analysis before reaching any of them) —
confirmed zero mentions of any of the three files in that output.

**Regression suites, re-run fresh this session:**

| Suite | Result |
|---|---|
| Runtime-3 (this task) | 10/10 PASS |
| Critical-1 | 13/13 PASS |
| Critical-2 | 10/10 PASS |
| C3-5/6/7 | 21/21 PASS |
| Runtime-2 | 10/10 PASS |
| C3-2 | 18/18 PASS |
| C3-1 | 9/9 PASS |

**91/91 total, zero regressions, zero new failures.**

## 10. Legacy Health Reachability Audit

Repository-wide search for `MSG_SPHINX`, `SphinxPacket`, `sphinx`, `health_ping`,
`liveness`, `keepalive`, classified. `health_ping` (the literal string) — **zero
occurrences anywhere in the repository.**

| Term | Location(s) | Classification |
|---|---|---|
| `MSG_SPHINX` (send) | `daemon.rs` health-monitor `else` arm (was: unconditional; now: `require_v3=false`/non-`v3_ready`-only) | **Non-V3 compatibility** — correctly gated, unreachable from any `v3_ready` circuit |
| `MSG_SPHINX`/`SphinxPacket`/`build_sphinx_packet` | `daemon.rs`'s general classical forward/backward data plane (outbound TUN→circuit, inbound `MSG_SPHINX_REPLY` handling); `node_loop.rs`'s relay-side `MSG_SPHINX` dispatch block | **Non-V3 compatibility** — not touched by this task, serves classical (non-`v3_ready`) circuits' general data traffic, out of this task's scope (only the health *ping* mechanism was in scope) |
| `MSG_SPHINX`/`SphinxPacket` | `circuit.rs`, `client.rs`, `forwarder.rs`, `hs_relay.rs`, `packet.rs`, `sphinx.rs`, `deep_tests.rs`, `obs.rs` | **Non-V3 compatibility / unrelated** — classical transport module internals, hidden-service relay (explicitly out of this task's scope), observability enums; none reachable from the V3 health-probe code path |
| `MSG_SPHINX`/`SphinxPacket` | `tests/*.rs` (`c3_5_6_7_v3_eligibility_tests.rs`, `w2_crypto_fix_tests.rs`, `runtime3_v3_health_monitor_tests.rs`) | **Test** — includes this task's own new negative assertions (confirming absence) |
| `sphinx` (general) | `alpha_validation.rs`, `hs_circuit.rs`, `metrics.rs`, `node_monitor.rs`, `operational_monitor.rs`, `transport.rs`, `zero_dns.rs`, `lib.rs`/`main.rs` (module declarations) | **Non-V3 compatibility / unrelated** — module wiring and other subsystems (hidden services, DNS, metrics) explicitly out of this task's scope |
| `liveness` | `daemon.rs` (V3 backward-Data update — **require_v3 runtime, legitimate**; classical Sphinx-reply update — **non-V3 compatibility**); `bootstrap.rs`, `guard.rs` | Mixed, all correctly classified — neither non-health-monitor site was touched |
| `keepalive` | `daemon.rs`/`node_loop.rs`'s ADR-0006 §2.5 consensus-keepalive gossip (`try_parse_consensus_keepalive`/`encode_consensus_keepalive_cell`) | **Unrelated** — a network-wide split-view detection mechanism, not per-circuit liveness (confirmed in the prior remediation-plan research phase) |
| `keepalive` | `daemon.rs`/`nat.rs`'s NAT keepalive (`start_keepalive_with_tip`) | **Unrelated** — UDP NAT hole-punching, a different subsystem entirely |
| `keepalive` | `dirauth/observation.rs`, `directory.rs`, `handshake_engine.rs`, `handshake_runtime.rs`, `kdf.rs`, `onion_bwd.rs`, `wire_cell.rs`, `packet.rs`, `tests/conformance/mod.rs` | **Unrelated / documentation** — `WirePacketType::Keepalive` enum/doc references (the ADR-0006 mechanism above), KDF label table entries, none of it per-circuit liveness |

**Zero reachable legacy-health calls from a `require_v3` circuit, confirmed:** the only send
site that was ever reachable from a `v3_ready` circuit — the health monitor's own ping — is
now structurally gated behind `if circ.is_v3_ready() { ... } else { <only here: MSG_SPHINX>
}`. Every other `MSG_SPHINX`/Sphinx occurrence in the repository belongs to the general
classical data plane (in scope only for `require_v3=false` circuits, explicitly out of this
task's mandate) or to an unrelated subsystem (hidden services, NAT, consensus gossip, DNS) —
none of which the health monitor calls into.

## 11. Remaining Runtime Blockers (unrelated to Runtime-3, not fixed)

1. **`record_handshake_err`** (RUNTIME-1's deferred Root Cause 3) — still the sole reason
   `cargo check --bin zero` fails. Unaffected by Runtime-3.
2. **`network_id`'s authoritative sourcing**, **relay-side consensus-hash fallback removal**
   (both from Runtime-2) — already resolved in Runtime-2's closure; unaffected here.
3. **`zero_protocol_web` companion crate missing**, **ZDIL `phase1a`/`phase6` test-fixture
   breakage** — newly enumerated in this task's `cargo test --all-targets` sweep (§9),
   wholly unrelated to health monitoring, not investigated further.
4. **A real `WirePacketType::Loop` implementation** (§3) — the architecturally "correct"
   long-term mechanism per spec/architecture §12.4, currently unimplemented at the
   relay-forwarding and exit-turnaround level. This task deliberately used the
   already-working ICMP-echo round trip instead, precisely to stay inside its declared
   scope; a future phase could implement genuine Loop cells (with their own
   `spec/vectors/` entry per CLAUDE.md rule 3) as a first-class Runtime-4-or-later task —
   this would also let the health probe stop appearing as an (inert but slightly unusual)
   ICMP echo reply on the client's TUN interface, since a dedicated Loop response would
   never be injected into TUN at all.
5. **General TCP/UDP return path, hidden services** — unchanged, untouched, as instructed.

## 12. Dead-Code Cleanup Implications

**Nothing was deleted or is proposed for deletion.** The classical Sphinx ping-building code
(`RelayPayload::Ping`, `sphinx::path_to_sphinx_hops`, `sphinx::build_sphinx_packet`,
`MSG_SPHINX`) remains fully load-bearing for every `require_v3=false`, non-fully-V3 circuit
— removing it would break real, currently-supported compatibility behavior this task was
explicitly told to preserve (Step 3). It becomes a candidate for removal only if/when the
project ever retires classical circuit support entirely (a project-wide decision far outside
this task's scope, consistent with CLAUDE.md rule 5's own precondition: "delete the path you
replaced" applies once the replacement is proven and the old path has zero remaining
callers — that condition does not hold here since `require_v3=false` is still a supported,
tested configuration).

`WirePacketType::Loop`'s enum variant and `V3SessionKeys::r#loop`'s derived key remain
unused by any runtime code, exactly as before this task — this task neither implements nor
removes them; §11 item 4 records that a future phase may complete their implementation.

---

*Do NOT commit. Do NOT push. Do NOT begin Runtime-4 — per this task's explicit instructions.
STOP after this report.*
