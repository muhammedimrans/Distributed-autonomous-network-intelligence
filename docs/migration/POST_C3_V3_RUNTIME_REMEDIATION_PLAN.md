# Post-C3 V3 Runtime Remediation Plan

**Status:** Research and planning only. No source files were modified to produce this
document. Nothing in this document has been committed or pushed.

**Predecessor:** `docs/migration/POST_C3_V3_RUNTIME_CONFORMANCE_AUDIT.md` (verdict: **V3
RUNTIME PARTIALLY PROVEN**). This plan turns that audit's four "remaining blockers" into
five concretely scoped, ordered, evidence-based remediation items (the original four
generalized into five once the TCP/UDP return-path investigation surfaced a second,
independent defect inside it — see Gap 2 and Gap 4 below).

All file:line references were re-verified against the working tree in this session
(`cargo check --bin zero` was re-run fresh; every quoted line was re-read from disk).
None of it is taken on faith from prior reports, per this task's own instruction.

---

## 1. Executive Summary

Five runtime gaps stand between the current `require_v3` implementation (C3-5/C3-6/C3-7,
commit `940fdab`) and a V3 data path that is provably equivalent to the classical path it
replaces:

| # | Gap | Classification | Severity |
|---|-----|-----------------|----------|
| 1 | `zero` binary does not compile (6 pre-existing errors, 3 root causes) | MECHANICAL (2 of 3) / RUNTIME INTEGRATION (1 of 3) | Blocks everything below — nothing here is testable as a real binary until this is fixed |
| 2 | Handshake transcript binding: `network_id` and `consensus_hash` are hardcoded on the client, not sourced from verified state | SECURITY FIX (consensus_hash) / ARCHITECTURAL DECISION REQUIRED (network_id) | **Critical — see below, this is not just a hardening gap** |
| 3 | V3 health monitor still sends classical Sphinx `MSG_SPHINX` liveness pings on `require_v3` circuits | RUNTIME INTEGRATION | Medium — wasted traffic + wrong liveness signal, not a security hole |
| 4 | General TCP/UDP return path: V3 exit silently drops all non-ICMP response traffic | RUNTIME INTEGRATION | High — `require_v3=true` currently cannot serve real web/TCP traffic at all |
| 5 | Hidden services (`hs_circuit.rs`/`intro_circuit.rs`/`rendezvous_circuit.rs`/`hs_vanguard.rs`) never check `require_v3` and always build classical PQ-hybrid circuits | ARCHITECTURAL DECISION REQUIRED | High — a `require_v3=true` node still runs fully classical crypto for `.zero` traffic, silently |

**The single most important new finding in this plan is inside Gap 2**, discovered while
tracing "determine the correct existing source of verified network_id/consensus hash": the
relay side of the V3 handshake (`node_loop.rs:1282-1287`) already reads the live,
verified `consensus_tip` singleton for `consensus_hash`, while the client side
(`daemon.rs:4147`) unconditionally hardcodes `consensus_hash = [0u8; 32]`. Both sides feed
this value into the same transcript-hash computation that gates the handshake's auth-tag
verification (`client_complete` / `relay_handle_v3_create`). Today this "works" only
because relay-side `consensus_tip` is typically still empty (`None` → `[0u8;32]` fallback)
in the test/audit conditions this project has exercised so far. **The moment any relay in
a real deployment has fetched and verified a real consensus document, its `consensus_hash`
will stop being all-zero, the client's will still be all-zero, the transcript hashes will
no longer match, and every V3 handshake through that relay will fail.** This is not a
hardening nice-to-have — it is a correctness defect that makes V3 handshakes brittle
against the exact real-world condition (a relay with live consensus) that the whole
consensus/DirAuth system in C3-2/C3-3/C3-4 exists to produce. It must be fixed before any
of the other gaps are meaningfully testable end-to-end.

---

## 2. Current Runtime State (carried forward from the Post-C3 audit, re-verified)

- `cargo build --lib` / `cargo test` (against the rlib) succeed; the `zero_protocol`
  library compiles cleanly except for pre-existing warnings.
- `cargo check --bin zero` fails with exactly 6 errors from 3 root causes (Gap 1, §3).
  **The daemon binary — the only thing that can actually run a V3 circuit end-to-end on
  real UDP sockets — has never compiled during this entire audit/remediation window.**
  Every C3-2 through C3-5/6/7 claim about `require_v3` runtime behavior is therefore a
  claim about code that has been verified by direct source inspection and by rustc's
  type/borrow checker on `cargo build --lib`, but never by an actual running process.
- `require_v3=true` circuits, once the binary compiles, correctly:
  - restrict path selection to ML-KEM-768-capable hops (`select_path_require_v3`,
    `directory.rs`),
  - dispatch exclusively to `build_one_circuit_v3` (never `build_one_circuit_tls` or
    `build_one_circuit`) at all three real call sites in `daemon.rs`,
  - hard-fail (no downgrade) if any hop lacks V3 capability or if the V3 handshake fails,
  - correctly forward and backward ICMP-echo traffic end-to-end through the real
    `onion_fwd`/`onion_bwd` layer functions.
- `require_v3=true` circuits do **not** currently:
  - bind their handshake transcript to a verified consensus hash on the client side (Gap 2),
  - get liveness-checked without also emitting dead classical Sphinx traffic (Gap 3),
  - carry any TCP or UDP payload beyond the initial forward leg — the return leg is
    silently dropped at the exit (Gap 4),
  - get enforced at all for hidden-service circuits (Gap 5).

---

## 3. Gap 1 — `zero` Binary Does Not Compile

**Classification: MECHANICAL (root causes A and C) / RUNTIME INTEGRATION (root cause B)**

Fresh `cargo check --bin zero` output (re-run this session) shows exactly 6 errors,
resolving to 3 independent root causes:

### Root cause A — `crate::tls_transport::connect_tls_guard` does not exist
- **Errors:** `E0425` at `src/daemon.rs:4250`, plus the resulting `E0282` (type annotation
  needed) one line later — 2 of the 6 errors.
- **Call site:** `build_one_circuit_tls` (`daemon.rs:4207+`), the **legacy, non-V3**
  TLS-guard-transport circuit builder. Reachable only when `require_v3=false &&
  use_tls=true` — the C3-5/6/7 dispatch (`daemon.rs:2050`) never reaches this function
  when `require_v3=true`.
- **Root cause:** `src/tls_transport.rs` defines `TlsTransport`, `TlsConn`,
  `TlsListener`, `GuardTlsListener`, `GuardTlsSession`, and cell send/recv helpers, but
  **no client-side "connect" function at all**. This is not a rename — grepping the whole
  module for `pub fn`/`pub async fn` confirms no equivalent function exists under any
  name. The function was called before it was ever implemented.
- **Runtime behavior impact of fixing it:** Implementing a real TLS client connector adds
  new capability to the classical (non-V3) TLS-guard path only. It cannot fix Gap 1 alone
  without either (a) a real `tokio_rustls`-based client connect implementing cert pinning
  against `guard_cert_der`, which is genuine new code, not mechanical, or (b) a minimal
  stub that makes `build_one_circuit_tls` return `Err("TLS guard transport not
  implemented")` immediately, which compiles cleanly and changes nothing for `require_v3`
  users (who never call this function) or for non-TLS classical users (`build_one_circuit`
  is untouched). **Recommended smallest safe fix: option (b), the stub.** It unblocks the
  other 5 gaps without expanding runtime surface, and defers the real TLS-guard
  implementation to a dedicated task if the project still wants that legacy transport.
- **Classification: RUNTIME INTEGRATION** (stub is mechanical in isolation, but the
  decision to stub-vs-implement is a real scope call, so it is graded up from pure
  MECHANICAL).

### Root cause B — `transport::self_test()` does not exist
- **Errors:** `E0425` at `src/main.rs:223` and `src/main.rs:248` — 2 of the 6 errors.
- **Call sites:** the `zero transport` CLI subcommand (line 223) and the `zero sphinx`
  CLI subcommand's second self-test stage (line 248). Both are operator-invoked
  diagnostic commands, never reached by `client`/`node`/`daemon`/VPN runtime code.
- **Root cause:** `src/transport.rs` has `wrap`/`unwrap`/`obfs4_wrap`/`obfs4_unwrap`/
  `tls_wrap`/`tls_unwrap`/`http_wrap`/`http_unwrap` and internal `#[cfg(test)]` unit
  tests, but never had a `pub fn self_test() -> bool`. rustc's own suggestion
  (`use crate::sphinx::self_test`) is a false lead — `sphinx::self_test()` is a **different**
  self-test (Sphinx onion-packet round-trip) already called correctly at `main.rs:241` one
  branch away. The intended "Transport Self-Test" described in the surrounding `println!`s
  (raw/obfs4-lite/tls-cover/http-cover wrap round-trip) was never written.
- **Smallest safe fix:** add `pub fn self_test() -> bool` to `transport.rs` that
  round-trips `wrap`/`unwrap` for each `TransportType` variant and returns `false` on any
  mismatch — mirroring the existing internal unit tests' assertions, just exposed and
  aggregated. Purely additive, zero effect on any code path other than these two CLI
  subcommands.
- **Classification: MECHANICAL.**

### Root cause C — `ReputationStore::record_handshake_err` does not exist
- **Errors:** `E0599` at `src/daemon.rs:4179` and `src/daemon.rs:3822` — 2 of the 6 errors.
- **Call sites:** both are in the `Err(e)` arm of a per-hop V3 handshake attempt inside
  `build_one_circuit_v3`'s two implementations (V3-with-STUN and V3-without-STUN
  variants), immediately before returning `Err(...)` on handshake failure (fail-closed,
  correct per CLAUDE.md — the missing method does not affect the fail-closed behavior
  itself, only whether the failure is scored).
- **Root cause:** `reputation.rs` has `record_handshake_ok` (success side, uses
  `DELTA_HANDSHAKE_OK`) but genuinely never got a failure-side counterpart — there is no
  `DELTA_HANDSHAKE_ERR`/`DELTA_HANDSHAKE_FAIL` constant either. This is symmetric to how
  `record_circuit_success`/`record_circuit_failure` both exist, but the handshake-scoped
  pair is half-missing.
- **Smallest safe fix:** add `pub fn record_handshake_err(&mut self, node_id: &str)` to
  `reputation.rs`, mirroring `record_handshake_ok`'s structure but applying a new negative
  delta constant. Purely additive; does not change the existing fail-closed control flow at
  either call site, only adds reputation scoring feedback for a code path that already
  returns `Err`.
- **Classification: MECHANICAL.**

**Net assessment:** none of the 6 errors are architectural. Two of three root causes are
pure additions (new function, new method) with zero behavioral risk to `require_v3`
circuits. The third (Root cause A) is not on the `require_v3` path at all and can be
neutralized with a one-line stub. **Gap 1 is the correct first item in the dependency
order (§8) — everything else in this plan is unverifiable against a real process until
the binary exists.**

---

## 4. Gap 2 — Handshake Transcript Binding (`network_id`, `consensus_hash`)

**Classification: SECURITY FIX (`consensus_hash`) / ARCHITECTURAL DECISION REQUIRED
(`network_id`)**

### Call graph (traced fresh this session)

`build_one_circuit_v3` (`daemon.rs:4138-4160`, and its STUN-variant twin at
`daemon.rs:~4453/4528` per the earlier audit) →
`handshake_runtime::client_handshake_v3(..., network_id, ..., consensus_hash, ...)`
(`handshake_runtime.rs:112-124`) → `client_initiate(network_id, ...)` (builds the outgoing
CREATE payload and the pending transcript state) and `client_complete(pending,
created_payload, ..., consensus_hash)` (`handshake_runtime.rs:213-221`, verifies the
relay's auth tag against a transcript hash that is a function of, among other things,
`network_id` and `consensus_hash` — see `transcript.rs:10,30,48`, which documents
`u32(network_id)` as "first field after label" in the transcript preimage, and has a
dedicated ADR-0001 test vector confirming `network_id=1` vs `network_id=2` **must** produce
different transcript hashes).

Mirror on the relay side: `node_loop.rs:1279-1298` → reads `consensus_hash` from
**`consensus_tip.read()...unwrap_or([0u8; 32])`** (line 1282-1287) — i.e. the relay
**already reads the live, verified singleton** — and passes a **locally hardcoded**
`network_id = 1u32` (line 1288) into `handshake_runtime::relay_handle_v3_create`.

### The asymmetry (new finding this session)

| | `network_id` | `consensus_hash` |
|---|---|---|
| Client (`daemon.rs:4146-4147`) | hardcoded `1u32` | hardcoded `[0u8; 32]` — **always**, unconditionally |
| Relay (`node_loop.rs:1282-1288`) | hardcoded `1u32` | reads live `consensus_tip` singleton, falls back to `[0u8;32]` **only if unpopulated** |

`network_id` is symmetric today (both sides hardcode the same constant) — it is a
*weakness* (no real mainnet/testnet domain separation, ADR 0001's whole purpose defeated)
but not a *live bug*: handshakes succeed because both sides agree.

`consensus_hash` is **not** symmetric. Once a relay's `consensus_tip` singleton is
populated by a real verified consensus fetch (the exact condition C3-2/C3-3/C3-4 exist to
produce), the relay's `consensus_hash` becomes a real 32-byte hash while the client's stays
all-zero forever. Since both values feed the same transcript hash that gates auth-tag
verification, **every V3 handshake against that relay will then fail** — not with a
security-relevant rejection, but with an ordinary transcript mismatch indistinguishable
from a corrupted packet. This reproduces in the source without needing to run anything:
`daemon.rs:4147` has no conditional, no `DirectoryClient::consensus_hash()` call, no
fallback logic — it is a literal `let consensus_hash = [0u8; 32];` with no comment
explaining it as intentional.

### Correct existing source (no new trust source needed)

`directory.rs:283-293` — `DirectoryClient::consensus_hash(&self) -> Option<[u8; 32]>` —
its own doc comment states verbatim: *"The verified consensus hash
`handshake_engine::client_complete()` requires as `consensus_hash`."* This is already the
correct, already-verified, already-used-elsewhere source; it reads the same
`live_consensus_tip()` singleton the relay reads. **No new trust source, no schema change,
no ADR is needed to fix the `consensus_hash` half of this gap** — `build_one_circuit_v3`
simply needs to call `DirectoryClient::consensus_hash()` (or thread the already-live
`consensus_tip` handle it has access to elsewhere in `daemon.rs`) instead of hardcoding
`[0u8; 32]`, mirroring exactly what the relay side already does. This is why the
`consensus_hash` half is classified **SECURITY FIX** and not ARCHITECTURAL DECISION
REQUIRED — the correct source already exists in the codebase and is a mechanical wiring
change, but the consequence of *not* fixing it (transcript binding to consensus state is
currently a no-op, defeating the anti-replay-across-epochs property the design intends) is
a security property, not a style issue.

### `network_id` remains genuinely open

Unlike `consensus_hash`, `network_id` has **no live source at all** to read from.
`grep`ing `dirauth/consensus.rs` and `dirauth/vote.rs` confirms `network_id` is not a field
on `ConsensusDocument` or `RelayListing`/`RelayNetworkInfo` today. The only place
`network_id` is discussed as a real concept is `document/decisions/0001-network-id-domain-separation.md`,
whose own status line reads **"Proposed — awaiting sign-off."** Per CLAUDE.md rule 2 ("No
`spec/` change without an ADR") and rule 1 ("Nothing goes on the wire that is not specified
in `spec/`"), promoting `network_id` to an authoritative, per-network, consensus-carried
value requires ADR 0001 (or its successor) to actually be signed off and the schema change
to land in `spec/` — that is out of scope for a remediation task that is explicitly
forbidden from inventing schema. **This half of Gap 2 is classified ARCHITECTURAL DECISION
REQUIRED**, with one safe interim option documented for completeness (not a
recommendation to bypass the ADR): promote the currently-duplicated magic number `1u32` on
both sides to a single named constant (e.g. `NETWORK_ID_MAINNET: u32 = 1`) sourced from
`ZeroConfig`/build config rather than typed twice — this does not touch the wire format
(network_id is never serialized as a standalone field; it only feeds the transcript hash
locally on each side, confirmed by `transcript.rs:10`'s comment "first field after label"
describing the *transcript preimage*, not a wire message field) and does not require
`spec/` or ADR sign-off because it changes no on-wire bytes and no verification semantics —
it only removes accidental duplication of the same magic number. It does **not** provide
the actual cross-network domain separation ADR 0001 is for; that still requires the ADR.

---

## 5. Gap 3 — V3 Health Monitor Still Emits Classical Sphinx Liveness Traffic

**Classification: RUNTIME INTEGRATION**

### What was actually found (more precise than the prior audit's framing)

`spawn_health_monitor` (`daemon.rs:502-638+`) has two logically separate parts:

1. **The active probe** (`daemon.rs:544-566`), which on **every** `HEALTH_CHECK_INTERVAL_SECS`
   (5s) tick, for **every** circuit index with no branch on `circ.v3_ready` at all, builds a
   classical Sphinx onion packet via `crate::sphinx::path_to_sphinx_hops` +
   `crate::sphinx::build_sphinx_packet` wrapping a `RelayPayload::Ping`, and sends it as
   `MSG_SPHINX`. This part was **not** touched by C3-5/6/7.
2. **The rebuild-on-death decision** (`daemon.rs:601+`), which **was** made
   `require_v3`-aware in C3-5/6/7 (per the doc comment at lines 512-516: a dead V3 circuit
   is rebuilt only via `select_path_require_v3` + `build_one_circuit_v3`, never a legacy
   fallback).

So the C3-5/6/7 fix was applied to the *consequence* of a stale ping (what happens when
one is declared dead) but not to the *cause* (the ping itself is still classical Sphinx,
sent unconditionally, on circuits whose hops may have no classical Sphinx key material to
respond meaningfully to it in the first place — V3-only relays' `node_loop.rs` handling for
`MSG_SPHINX` still exists and processes it via the ordinary classical relay path, so it is
not rejected outright, but a `require_v3` circuit's hops were selected and verified purely
as V3 relays, and the resulting classical "pong" (if any) has no defined relationship to
that hop's V3 session state).

### Where real V3 liveness signal actually comes from today

`daemon.rs:2929-2977` — the V3 backward-Data-cell handler — updates the exact same
`last_pong_ms[recv_cidx]` array (line 2967-2977, "Update liveness timestamp for circuit
health monitor") whenever a genuine V3 return cell is successfully peeled. This is real and
correct, but it is **entirely a byproduct of active user traffic**: there is no dedicated
V3-native keepalive/ping cell in current use for this purpose. (`WirePacketType::Keepalive`
/ ADR 0006 §2.5's `try_parse_consensus_keepalive`, handled just above at
`daemon.rs:2906-2927`, is the network-wide gossip/split-view consensus cross-check
mechanism — a different concept entirely, not per-circuit liveness, confirmed by its own
handler updating `observations`, not `last_pong_ms`.)

**Net effect:** an *idle* `require_v3` circuit (no in-flight TCP/UDP/ICMP traffic) has no
mechanism to refresh its own liveness — the classical ping that would normally do this is
sent but structurally cannot produce a matching V3 pong, and there is no V3-native
keepalive cell wired to circuit liveness. Combined with Gap 4 (general TCP/UDP responses
never come back at all), a `require_v3` circuit carrying only TCP/UDP traffic will look
"stale" to the health monitor and eventually be torn down and rebuilt even while the
underlying transport is fine, purely because the liveness-refresh mechanism was never
ported.

### Correct V3-native mechanism (no new primitive required)

The building blocks already exist and should be reused rather than inventing a new cell
type: `onion_fwd::build_client_forward_cell` / `onion_bwd::build_exit_return_cell` already
carry an IP payload through 1220-byte inner-MTU cells; the same round-trip machinery used
for ICMP-echo liveness today (`daemon.rs:1403-1427`, `node_loop.rs:1402-1427`) can carry a
small non-IP "V3 ping" payload the same way `RelayPayload::Ping`/`Pong` do today for the
classical path, as long as it stays inside the existing 1220 B inner MTU and does not
introduce a new on-wire *format* beyond what `spec/` already allows for Data-type cells.
Concretely: the smallest-diff fix is (a) gate the existing classical-ping send at
`daemon.rs:544-566` behind `if !circ.v3_ready`, and (b) for `v3_ready` circuits, either
rely solely on the existing traffic-driven `last_pong_ms` update (accepting that a fully
idle V3 circuit needs a periodic no-op V3 Data cell to stay "alive" in the health monitor's
eyes) or add a minimal V3 keepalive payload built with the same `onion_fwd`/`onion_bwd`
primitives already used for ICMP. Because this touches the *content* of what circuits
carry (a new payload convention on top of already-spec'd Data cells, not a new cell type),
it should be scoped and reviewed as a runtime-integration task rather than treated as pure
mechanics — hence RUNTIME INTEGRATION rather than MECHANICAL, and it explicitly does **not**
require an ADR (no wire-format change, no new `spec/` entry, no new packet type).

---

## 6. Gap 4 — General TCP/UDP Return Path

**Classification: RUNTIME INTEGRATION**

### Confirmed trace: classical path (fully wired, for contrast)

`node_loop.rs:2260-2331` (classical `SphinxProcessResult::Exit` handling) — for TCP/UDP
(`protocol == 6 || protocol == 17`), calls `forwarder.forward_packet(&ip_pkt, reply_dest,
synthetic_cid, fwd_reply_tx.clone(), exit_k_reply)` (line 2308-2316). Inside
`forward_packet` (`forwarder.rs:631-810+`):
- UDP: binds an ephemeral socket, sends the payload, spawns a task that waits (with
  timeout) for a reply, rebuilds an IP/UDP packet, and sends it back **wrapped as
  `MSG_SPHINX_REPLY`** with a MAC computed via `crate::sphinx::compute_reply_mac(&e.reply_key,
  &padded)` (`forwarder.rs:704-724`) — entirely classical Sphinx reply-key machinery.
- TCP: opens a persistent `TcpStream` per 5-tuple, proxies bytes bidirectionally, and
  writes replies back the same way (Sphinx-reply-keyed `MSG_SPHINX_REPLY`).
- `ForwardTable`/`FlowKey`/`FlowEntry` track the NAT-style ephemeral-port mapping needed to
  route an unsolicited inbound reply back to the correct circuit/reply-key.

This confirms the call site the earlier audit flagged (`node_loop.rs:2309`) **is** inside
the classical `MSG_SPHINX` exit-handling block, not a shared or V3-agnostic helper — the
entire `forward_packet` return path is keyed to classical Sphinx reply MACs
(`reply_key: [u8; 32]`, `compute_reply_mac`), which have no defined relationship to
`V3SessionKeys` or the `onion_bwd` backward-cell format.

### Confirmed trace: V3 path (the gap)

`node_loop.rs:1391-1451` (V3 forward-Data handling, exit-hop branch) —
`recover_exit_payload` succeeds, `is_icmp_echo` is checked and handled fully (build reply,
`onion_bwd::build_exit_return_cell`, send back — real, working). The `else if
crate::ip_pkt::is_ip_packet(&ip_pkt)` branch (line 1428-1430) does **only**
`crate::obs::event_exit_forward(crate::obs::ExitTrafficKind::Other)` — a telemetry counter
increment — and nothing else. No socket is opened, no `forwarder.forward_packet`
equivalent is called, no flow-table entry is created, no response is ever awaited or
returned. **This is a silent drop**, confirmed by direct reading, not inference: there is
no other code path between this line and the loop's `continue`.

### What's missing, concretely

A V3-native equivalent of `ExitForwarder::forward_packet` that:
1. Opens the same kind of ephemeral UDP socket / persistent TCP connection
   `forwarder.rs` already knows how to open (the socket/TCP-connect/NAT-rewrite logic in
   `rewrite_src_ip`, `ExitForwarder::tcp_conns`, `ForwardTable` is transport-agnostic and
   reusable as-is),
2. On receiving a reply, builds it with `onion_bwd::build_exit_return_cell` (the same
   function already used for the ICMP case at `node_loop.rs:1406-1414`) instead of
   `pad_to_cell` + `compute_reply_mac` + `MSG_SPHINX_REPLY`,
3. Needs a session/CID mapping equivalent to `ForwardTable`'s ephemeral-port → `FlowEntry`
   table, but keyed to `(sess.cid, sess.hop_index, sess.keys)` (the V3 session state
   already resident in `CircuitCore.v3_sessions`) instead of `(reply_to: SocketAddr,
   reply_key: [u8;32])` — the V3 exit has no "reply_to" UDP address to send directly to
   the way the classical exit does (`reply_dest = from`, the upstream mix hop); it must
   route the return cell back through `sess.upstream` using `onion_bwd::apply_relay_backward_layer`
   the same way the existing V3 backward-cell relay-hop code already does
   (`node_loop.rs:1373-1389`), not a direct `socket.send_to`.
4. MTU/MSS: `onion_bwd::MAX_BWD_IP_LEN = 1220` (already a named constant, used and
   enforced for the ICMP case at `node_loop.rs:1405`) is the same inner-MTU budget a
   TCP/UDP response IP packet would need to respect — no new constant is needed, but a
   TCP response can legitimately be a full-MTU packet (unlike a small ICMP echo reply), so
   response fragmentation/fan-out across multiple backward cells (or a documented MSS clamp
   at the exit, informing the internal TCP stream's own segment size) needs to be a
   designed part of this work, not an afterthought — this is why the item is
   RUNTIME INTEGRATION rather than MECHANICAL.
5. Replay/auth: the existing `SlidingReplayWindow` (`replay.rs`, confirmed correct and in
   use at `node_loop.rs:1365` for forward-direction cells) and the `onion_bwd` backward-cell
   MAC/auth machinery already used for ICMP replies are the correct primitives to reuse for
   TCP/UDP replies too — no new authentication primitive is needed, only extending its use
   to a new payload kind.
6. **Interaction with the existing Safe Exit policy: currently none, for either path.**
   `forwarder.rs`'s own `ExitPolicy` struct (`forwarder.rs:146-301`, block_bittorrent /
   block_smtp / block_low_ports / block_private_ip / blocked_domains, loaded from
   `~/.zero_protocol/exit_policy.toml`) is loaded once at boot **only** to print its
   settings to the log (`node_loop.rs:1039-1059`) and is separately loaded and enforced
   inside `socks5.rs`'s SOCKS5 CONNECT handler (`socks5.rs:594-595,651-652`) — but
   `ForwardTable::insert` (`forwarder.rs:324-367`), the function `forward_packet` actually
   calls, never calls `ExitPolicy::check`/`check_ip` at all. **The configured exit policy
   is not enforced on onion-circuit exit traffic today, classical or V3.** (There is also
   a second, unrelated, unused `ExitPolicy`/`ExitRule` type in `src/exit_policy.rs`,
   declared as a module in `main.rs`/`lib.rs` but never referenced from anywhere else in
   the codebase — dead code, pre-existing, out of scope to remove per this task's "do not
   delete anything" instruction, but worth flagging as a naming collision risk for whoever
   eventually wires policy enforcement into `forward_packet`.) A V3-native TCP/UDP return
   path implementation should wire real policy enforcement (using `forwarder::ExitPolicy`,
   the one actually loaded and printed at boot) into whatever new function is added,
   otherwise it inherits the classical path's silent policy-enforcement gap rather than
   fixing it — but that classical-path gap itself is out of scope for a V3-only
   remediation plan and is noted here only because Gap 4's fix would otherwise reproduce it
   in the new code.

---

## 7. Gap 5 — Hidden Services Never Check `require_v3`

**Classification: ARCHITECTURAL DECISION REQUIRED**

Fresh grep this session across `hs_circuit.rs`, `intro_circuit.rs`, `rendezvous_circuit.rs`,
`hs_vanguard.rs` for `require_v3`, `build_one_circuit_v3`, `is_v3_capable`: **zero matches
in all four files.** This is a complete, structural bypass, not a partial one.

- `hs_circuit.rs::build_hs_circuit` (its own doc comment: "mirrors
  `daemon::build_one_circuit()`... existing 0x30 PQ hybrid handshake") uses
  `crypto::generate_keypair()` + `crypto::pq_generate_keypair()` +
  `crypto::client_session` + `crypto::hybrid_derive_keys`, producing `crypto::SessionKeys`
  — a **different, older, pre-V3 "PQ hybrid" scheme**, not `handshake_engine::V3SessionKeys`.
  It has no `require_v3` parameter and no capability check on the hops it's given.
- `intro_circuit.rs:284` and `rendezvous_circuit.rs:296` both call `build_hs_circuit`
  unconditionally — there is no branch anywhere in either file that would call
  `build_one_circuit_v3` instead, regardless of the node's `require_v3` config.
- `hs_vanguard.rs` manages the L2/4-count and L3/8-count long-lived guard relay sets used
  as fixed intermediate hops for HS circuits (topology: `Service → Guard → L2 Vanguard →
  L3 Vanguard → Intro/Rendezvous Point`, persisted to `~/.zero_protocol/hs_vanguards.json`).
  It selects and rotates vanguard relays with no capability filter of any kind — a vanguard
  set can (and, absent any V3-capable-relay bias, statistically will) contain relays with
  no ML-KEM-768 key at all, which is irrelevant today only because `build_hs_circuit` never
  uses V3 key material regardless of what the vanguard set contains.

**Why this is ARCHITECTURAL DECISION REQUIRED and not RUNTIME INTEGRATION:** unlike Gaps
3 and 4, where "reuse the existing V3 primitives for a new use" is a bounded, mechanical-ish
integration task, hidden services raise a real policy question this plan is explicitly
forbidden from inventing an answer to (per the task's own instruction: "determine
whether/how require_v3 can/should apply without inventing policy"). Concretely, open
questions with no existing precedent in this repo:
1. Should `require_v3=true` reject/refuse to build hidden-service circuits at all until a
   V3-aware `build_hs_circuit` exists (fail-closed, consistent with the no-downgrade
   principle applied everywhere else in C3-5/6/7), or should HS circuits remain on the
   PQ-hybrid scheme indefinitely as a deliberately separate, still-supported protocol tier
   (in which case `require_v3` needs a documented scope: "applies to general
   traffic circuits only, not hidden services")?
2. `hs_vanguard.rs`'s vanguard sets are long-lived (1-7 day rotation) and persisted to
   disk in a schema that — like `GuardSetMember` (confirmed earlier in this engagement to
   have no `ml_kem_768` field) — was never designed with a capability field. Adding V3
   awareness to vanguard selection would need either a persisted-schema migration (which
   C3-5/6/7 was explicitly told not to invent) or a decision to always re-derive vanguard
   V3-eligibility live against the current consensus rather than persisting it.
3. Does bringing hidden services onto `V3SessionKeys` change the intro/rendezvous
   protocol's own message formats (`INTRODUCE1`/`RENDEZVOUS2`, referenced in
   `socks5.rs`'s own doc comment), which would itself need a `spec/` change and an ADR
   under CLAUDE.md rule 2 — or can the V3 session-key derivation be swapped in underneath
   an unchanged intro/rendezvous message format? This determines whether Gap 5's eventual
   fix is a `daemon.rs`-sized integration task or a genuine protocol-spec change.

None of these can be answered by code inspection alone; they are product/protocol
decisions. This plan's job is to surface them precisely enough that a dedicated ADR (or an
explicit "hidden services are out of `require_v3`'s scope" decision, documented the same
way C3-3/C3-4's OPTION C was) can be written — not to guess.

---

## 8. Dependency Order

```
 1. Gap 1  (binary build)              — must go first: nothing below is testable
    against a real running process until `cargo check --bin zero` succeeds.
        │
        ▼
 2. Gap 2  (transcript binding)        — must go second: every other gap's "it works"
    claim is currently unverifiable end-to-end because the handshake itself will start
    failing the moment a relay's consensus_tip is populated (§4). Fixing the
    `consensus_hash` half (SECURITY FIX, mechanical wiring) can proceed immediately once
    the binary builds. The `network_id` half (ARCHITECTURAL DECISION REQUIRED) can be
    deferred behind an ADR without blocking the rest of this order, since both sides
    already agree on the hardcoded value — deferring it does not reintroduce a live bug,
    only leaves the "no cross-network domain separation" weakness open.
        │
        ▼
 3. Gap 3  (health-monitor migration)  — depends on Gap 1 (needs a running process to
    observe liveness against) and benefits from Gap 2 being fixed first (a health monitor
    is not a meaningful signal if handshakes are silently failing for unrelated reasons).
    Does not depend on Gap 4.
        │
        ▼
 4. Gap 4  (TCP/UDP return path)       — depends on Gap 1 and Gap 2 (a return path is
    untestable if the forward handshake itself is broken under real consensus
    conditions). Independent of Gap 3, but doing Gap 3 first means the circuit carrying
    Gap 4's test traffic won't be spuriously torn down mid-test by a stale-liveness
    rebuild, so Gap 3 before Gap 4 is the pragmatic ordering even though it is not a hard
    dependency.
        │
        ▼
 5. Gap 5  (hidden-service enforcement) — depends on Gap 1 (compiles), and on the
    *outcome* of Gap 4's design (if HS circuits are ever moved onto `V3SessionKeys`, they
    need the same forward/backward data-plane primitives Gap 4 will have just extended/
    verified for TCP/UDP). Also depends on an ADR being written per §7 before any code
    changes — this is why it is last: it cannot be scheduled as an implementation task
    yet, only as a decision task.
        │
        ▼
 6. Final runtime audit                — re-run a Post-C3-style independent conformance
    audit (same structure as `POST_C3_V3_RUNTIME_CONFORMANCE_AUDIT.md`) once 1-5 are
    implemented, this time against a binary that actually runs, with real
    forward+backward TCP/UDP traffic and a real live consensus document, to produce an
    updated verdict (target: V3 RUNTIME PROVEN).
```

Gaps 3 and 4 do not depend on each other and could in principle be parallelized by two
different implementers once Gaps 1-2 land, but both touch `node_loop.rs`'s V3 Data-cell
handling block (Gap 3 potentially adds a V3 keepalive payload convention there; Gap 4 adds
the TCP/UDP return-path branch there) — doing them serially avoids a merge collision in a
security-sensitive file.

---

## 9. Security Implications

- **Gap 2 is the only item in this plan with an active, not-yet-triggered correctness/
  security defect** (transcript mismatch once relay consensus_tip populates — see §4).
  It should be treated as the highest-priority fix after the binary-build unblock, ahead
  of new-feature work like Gap 4, even though Gap 4 is "bigger."
- Fixing Gap 2's `consensus_hash` half restores the intended anti-replay-across-epochs
  property (a captured handshake transcript from one consensus epoch cannot be replayed
  against a relay operating under a different, later-verified consensus) — currently a
  no-op since both sides can trivially agree on `[0u8;32]` in the degenerate case, and
  will simply break (not silently downgrade — an outright failure) in the live-consensus
  case, per CLAUDE.md's "never downgrade silently" invariant. This is a fail-closed defect
  (breaks connectivity) rather than a fail-open one (leaks security) — consistent with
  rule 6, but still needs fixing for the protocol to function.
- Gap 4's fix must preserve CLAUDE.md's "never let a cryptographic failure produce an
  observable response" — the classical `forward_packet` path already has this property via
  uniform MAC-then-forward; any V3 equivalent must route failures (bad MAC, replay,
  malformed reply) through the same silent-discard pattern already used elsewhere in
  `node_loop.rs`'s V3 handling (e.g. `crate::obs::event_discard(DiscardReason::Auth)`),
  not a distinguishable error response.
- Gap 4's fix must also **not** introduce per-circuit byte counts or destination
  address/port into `obs`/telemetry (CLAUDE.md's forbidden-telemetry list) — the existing
  `crate::obs::event_exit_forward(ExitTrafficKind::Tcp/Udp)` counters (kind-only, no
  destination, no byte count) are the correct pattern to extend, not a new logging call
  with more detail.
- Gap 5's eventual fix must decide, and then enforce, whether hidden-service circuits are
  in-scope for the same no-downgrade guarantee `require_v3` already provides for general
  traffic — leaving them silently on the PQ-hybrid scheme is a real security posture
  question (weaker post-quantum guarantee for `.zero` traffic specifically) that operators
  running `require_v3=true` today have no visibility into.

---

## 10. Test Strategy (per gap, for when implementation begins — not run in this session)

- **Gap 1:** after each of the 3 root-cause fixes, re-run `cargo check --bin zero` and
  confirm the error count drops by exactly the expected amount (2, 2, then 2) with no new
  errors introduced — the same error-count-delta technique used throughout C3-5/6/7 for
  this same bin-only file. Once it compiles, `cargo build --bin zero` + a real `zero node`/
  `zero client` smoke run becomes possible for the first time in this engagement.
- **Gap 2:** a test vector confirming client-computed and relay-computed transcript hashes
  match when both read a real (non-zero) `consensus_hash` from a shared `live_consensus_tip()`
  value — the inverse of the existing `transcript.rs` ADR-0001 test (which already proves
  *different* `network_id` values diverge; a new test should prove *matching*
  `consensus_hash` values converge, and that today's asymmetric hardcoding would have
  failed it).
- **Gap 3:** a test asserting the classical Sphinx ping send at `daemon.rs:544-566` is
  never reached when `circ.v3_ready == true` (a `read_src()`-style structural assertion,
  consistent with the technique already used for bin-only code in C3-5/6/7), plus an
  integration-style test that `last_pong_ms` for an idle `require_v3` circuit is refreshed
  by whatever V3-native mechanism is chosen.
- **Gap 4:** integration test building a real V3 circuit, sending a forward TCP/UDP
  payload, and asserting a well-formed backward `WireCell` (via `onion_bwd`) is produced
  and correctly opens back to the original plaintext on the client side — mirroring the
  existing ICMP-echo round-trip test pattern already established for the V3 forward/
  backward path.
- **Gap 5:** blocked on the ADR from §7; once a decision exists, tests should assert
  whichever behavior is chosen (either "HS circuit build fails closed under
  `require_v3=true`" or "HS circuit build correctly selects V3-capable vanguards and uses
  `V3SessionKeys`") — not written until that decision is made, per this task's own
  "do not invent policy" instruction.
- Cross-cutting: CLAUDE.md's own two-consecutive-links payload-byte-difference test
  ("capture two consecutive links of one circuit; payload bytes MUST differ in >99% of
  positions") should be re-run against Gap 4's new TCP/UDP backward cells specifically,
  since it has so far only been validated (per the Post-C3 audit) against forward/ICMP
  traffic.

---

## 11. Dead-Code Dependencies (nothing deleted in this plan — future cleanup chain only)

| Legacy code | Becomes removable only after | Proof required before deletion |
|---|---|---|
| `forwarder.rs`'s classical `MSG_SPHINX_REPLY`-based reply construction inside `forward_packet` (UDP listener task + TCP proxy task reply paths, `forwarder.rs:704-724` and its TCP twin) | Gap 4 implemented, **and** the classical (non-V3) circuit-building path itself is retired project-wide (not scoped to this plan — `build_one_circuit`/`build_one_circuit_tls` remain load-bearing for any node with `require_v3=false`) | Zero remaining callers of `build_one_circuit`/`build_one_circuit_tls` anywhere in `daemon.rs`, confirmed by grep, plus a project-level decision that classical circuits are no longer supported at all — this is far outside the scope of "V3 remediation" and should not be attempted as a side effect of Gap 4 |
| `daemon.rs:544-566`'s classical Sphinx ping send | Gap 3 implemented **and** gated behind `if !circ.v3_ready` | Confirm via the Gap-3 structural test (§10) that the gate exists and is correctly placed before considering removing the classical branch entirely (it must stay for `require_v3=false` circuits) |
| `hs_circuit.rs::build_hs_circuit`'s PQ-hybrid scheme (`crypto::client_session`/`crypto::hybrid_derive_keys`) | Gap 5's ADR resolves in favor of migrating hidden services to `V3SessionKeys`, **and** that migration is implemented and tested | Zero remaining callers of `build_hs_circuit` from `intro_circuit.rs`/`rendezvous_circuit.rs` (currently the only two callers) after the migration lands — until the ADR exists this row cannot even be scheduled |
| `src/exit_policy.rs` module (`ExitPolicy`/`ExitRule`, unused by any real code path — confirmed this session, only referenced by its own module declaration and its own inline tests) | Not blocked on any V3 gap at all — it is unrelated dead code discovered as a side effect of Gap 4's exit-policy trace (§6). Flagged here for visibility only; deleting it is out of scope for this V3 remediation plan | A separate, dedicated task should confirm it was never meant to replace `forwarder::ExitPolicy` (name collision risk) before removing it |
| `daemon.rs:3141`-area classical 10-min/10MB rotation task's fully-inline classical handshake (already `if !zero_cfg.require_v3`-gated per C3-5/6/7, not further changed by this plan) | Same condition as the first row — only removable if classical circuits are retired project-wide | Not in scope for any gap in this plan |

**No code is deleted or scheduled for deletion by this plan.** This table exists solely to
satisfy the task's requirement to document the future cleanup dependency chain; every row's
precondition is "a decision or implementation this plan explicitly defers," consistent with
CLAUDE.md rule 5 ("delete the path you replaced") applying only once a replacement is
actually proven, not while it is still being built.

---

## 12. Exact Next Implementation Phase

Per the dependency order in §8, the next implementation phase (a future, separate task —
**not started by this plan**) should be scoped as:

**"Post-C3 Remediation Phase 1: Binary Build + Transcript Binding (Gaps 1 and 2)"**

- Fix Gap 1's three root causes (§3): stub or implement `connect_tls_guard`, add
  `transport::self_test()`, add `ReputationStore::record_handshake_err`.
- Fix Gap 2's `consensus_hash` half (§4): wire `build_one_circuit_v3` to read
  `DirectoryClient::consensus_hash()` (or the equivalent already-live `consensus_tip`
  handle available in `daemon.rs`'s scope) instead of the hardcoded `[0u8; 32]`, mirroring
  the relay-side pattern that already exists at `node_loop.rs:1282-1287`.
- Explicitly **defer** Gap 2's `network_id` half behind a decision: either write the ADR
  needed to promote it to a verified consensus field (full ADR-0001 sign-off path), or
  document a scoped, non-authoritative interim (named constant, still hardcoded, just not
  duplicated) — this decision itself, not the code, is the actual deliverable for that
  half.
- Re-run `cargo check --bin zero`, `cargo build --bin zero`, and the full existing test
  suite (`rustc`-direct-compile-against-rlib technique) to confirm zero regressions,
  matching the verification pattern used for every prior phase in this engagement (C3-2,
  C3-5/6/7).
- Write a completion report using the same structure as prior phase reports in
  `docs/migration/`, and a pre-commit scope audit before anything is committed — consistent
  with this entire engagement's established two-step (implement → audit → commit) pattern.

Gaps 3, 4, and 5 remain explicitly out of scope for that next phase and should be scheduled
as their own subsequent phases in the order given in §8, with Gap 5 additionally blocked on
an ADR that has not yet been requested or written.

---

*This document was produced by read-only source inspection and a single fresh
`cargo check --bin zero` run. No source files were modified. Nothing has been committed or
pushed.*
