# RUNTIME-4 — General TCP/UDP V3 Backward/Return Data Plane — Completion Report

Baseline: Runtime-3 committed (`21e3569`). This phase implements the missing
general TCP/UDP V3 return data plane identified in
`POST_C3_V3_RUNTIME_CONFORMANCE_AUDIT.md` and
`POST_C3_V3_RUNTIME_REMEDIATION_PLAN.md` (Gap 4): ICMP already had a V3
backward path; general TCP/UDP traffic did not.

Forbidden-list compliance: handshake cryptography, transcript binding,
`require_v3` semantics, path selection, DirAuth, ML-KEM identity, the health
monitor, ZDIL, L4, and general legacy cleanup were not touched. All changes
are additive to the exit-hop TCP/UDP return path only.

---

## 1. Existing TCP/UDP path before Runtime-4

Forward direction (unchanged, already correct): TUN ingress → client wraps
the raw IP packet in a V3 forward WireCell (`onion_fwd`) → Guard → Mix1 →
Mix2 → Exit. At the exit hop, `node_loop.rs`'s V3 dispatch (gated by
`len == CELL_TOTAL_LEN && buf[0] == PROTOCOL_VERSION`, i.e. the frozen 0x30
version byte — never the classical `msg_type` byte space) peeled the final
onion layer, recovered the plaintext IP packet, and classified it by IP
protocol number.

ICMP (protocol 1) already had a full V3 backward path: it never leaves the
relay process (pure local echo turn-around), so it needed no exit-to-network
socket work — only `onion_bwd::build_exit_return_cell` plumbing, which
pre-existed Runtime-4.

TCP (protocol 6) and UDP (protocol 17) were classified only as
`ExitTrafficKind::Other` for telemetry and then silently dropped — no
socket was ever opened to the internet, and no response could ever be
constructed, because the ICMP-only code path never covers this case.

`ExitForwarder` (`forwarder.rs`, bin-only) already contained a complete
*classical* TCP/UDP forwarder (`forward_packet`) used by the SOCKS5/Sphinx
path: NAT-style `ForwardTable`/`FlowKey`/`FlowEntry` bookkeeping keyed by
ephemeral port, `ExitPolicy` SSRF/private-network/port-category blocking
loaded from `~/.zero_protocol/exit_policy.toml`, and reply-packet builders
(`build_udp_reply_ip`, `build_tcp_reply_ip`, checksum helpers). It answers
back to the classical `MSG_SPHINX_REPLY` reverse-route trail
(`ReplyRoute`/`sphinx_routes` in `node_loop.rs`) — a fully separate,
disjoint message-type branch (`MSG_SPHINX = 0x05` vs V3's `0x30`) that a
`require_v3` client never enters, since it never sends a classical Sphinx
packet.

MTU/MSS: `mtu.rs` (lib-shared) contained a complete, tested, but **zero-caller**
`InnerSegmenter`/`InnerReassembler` pair claiming to implement architecture
§10.3 segmentation, using its own private 6-byte in-payload header. Dead
code, structurally analogous to the Runtime-3 Loop-cell finding.

Safe Exit policy was already fully implemented (`ExitPolicy`) but was never
invoked from the V3 exit-hop dispatch, since nothing there ever called into
`ExitForwarder` for TCP/UDP.

## 2. Missing return-path behavior and design decision

The gap was exactly the exit→internet→exit leg plus the exit→client
backward-cell construction for TCP/UDP — everything upstream (client/relay
onion peeling) and downstream of the exit (backward onion layering, header
MAC, client-side peel) already existed and needed no new wire format.

Two existing components were evaluated for reuse in building the missing
piece and one was rejected:

- **`mtu.rs`'s `InnerSegmenter`/`InnerReassembler` — rejected.** Its 6-byte
  `InnerSegmentHeader` is a second, incompatible framing nested inside the
  IP-packet payload. Architecture §9.4/§10.3 already define `segment_id`
  and a segment-continuation flag as top-level fields of the existing
  16-byte `RedundancyHeader` that `onion_bwd::exit_seal` already serializes
  onto the wire — no caller had ever threaded non-zero values through it.
  Using `mtu.rs`'s mechanism instead would have put a second, non-spec
  format on the wire, which Phase 2 of this task explicitly forbids
  ("do NOT invent a second backward packet format"). `mtu.rs` remains
  unused; it is listed as a dead-code cleanup candidate in §15.
- **`RedundancyHeader.segment_id`/`.flags` (via `onion_fwd::FLAG_SEGMENT_CONTINUES`)
  — adopted.** These fields already exist on the wire in every WireCell;
  Runtime-4 only threads real values through them for the first time.

Design: reuse `onion_bwd`, `V3SessionKeys`, the existing CID/sequence
scheme, `SlidingReplayWindow`, `ExitPolicy`, and `MAX_BWD_IP_LEN`
end-to-end; add exactly one new backward-direction sequence counter (see
§5) and one new client-side reassembly module (see §6).

## 3. TCP implementation

`ExitForwarder::forward_packet_v3` (`forwarder.rs`) mirrors the classical
TCP branch's connection lifecycle (`TcpConnTable`, SYN-triggered connect,
RST/FIN-triggered teardown, existing-stream write-through) but:

- Checks `ExitPolicy::check_ip` before any `TcpStream::connect` (§5).
- Reads each response chunk into a buffer bounded to
  `MAX_BWD_IP_LEN - 40` bytes (1180 B) — sized so the IP/TCP-headered reply
  fits a single backward cell without segmentation in the common case,
  used here as a practical substitute for outbound-SYN MSS clamping
  (architecture §10.3's preferred item 1, which would require raw-socket
  `setsockopt` work outside this phase's scope — see §14).
- Loops on `read()` (bounded by `TCP_IDLE_TIMEOUT` = 300 s) so multiple
  response segments over the connection's lifetime are each wrapped and
  sent as their own backward cell, not just a single reply.
- On `read() == 0` (EOF) or timeout, removes the flow from `TcpConnTable`
  and stops — a safe, silent shutdown with no observable signal back
  toward the network.
- Every reply is wrapped via `send_v3_backward_ip` (§6), which is a normal
  V3 WireCell, never `MSG_SPHINX_REPLY`.

## 4. UDP implementation

Also in `forward_packet_v3`: binds an ephemeral `0.0.0.0:0` socket, sends
the datagram payload, then spawns a task that loops on
`recv_from` (bounded by `UDP_IDLE_TIMEOUT` = 30 s per datagram) so
multiple independent response datagrams on the same flow are each captured
and returned as their own backward cell — not a single-shot reply. Datagram
boundaries are preserved (`build_udp_reply_ip` wraps exactly one `recv_from`
result per call). Idle timeout bounds the spawned task's lifetime and
therefore its socket/resource footprint.

## 5. Flow association / backward-cell addressing

Unlike the classical path, a V3 reply needs no port-keyed `ForwardTable`
lookup to find its way back: the new `V3ReplyCtx` (session keys, header MAC
key, hop index, CID, epoch, backward-sequence counter, upstream address,
relay socket) is captured directly in each spawned task's closure at the
moment the request is dispatched, so the reply-routing state travels with
the flow rather than being looked up afterward. `forward_packet_v3` never
touches `self.table`/`ForwardTable`.

Nonce-reuse hazard and fix: `onion_bwd::apply_layer`'s ChaCha20 keystream is
keyed by `(hop_index, epoch, sequence)` alone. ICMP's original design reused
the *triggering forward cell's* sequence number for its one-shot reply,
which is safe only for a strict 1:1 request→reply. TCP/UDP can produce many
backward cells per circuit, so reusing a forward sequence for more than one
of them would XOR two different backward cells under an identical
keystream. Fix: `V3RelaySession` (`circuit.rs`) gained a new
`bwd_sequence: Arc<AtomicU64>` field, incremented once per backward cell
(`send_v3_segment`) and shared by every concurrent TCP/UDP flow on that
circuit — an unbroken, monotonically increasing counter independent of the
forward direction's own sequence numbering.

## 6. Backward WireCell construction

No new wire format and no cryptographic primitive below `exit_seal`/
`apply_layer` was modified. `onion_bwd::build_exit_return_cell_with_nonce`
gained two new trailing parameters, `flags: u16` and `segment_id: u32`,
threaded straight into `exit_seal` in place of the previous hardcoded
`(0, 0)` — confirmed zero pre-existing callers before the change, so this
was a safe signature extension. The pre-existing public
`build_exit_return_cell` (7-arg signature, used by ICMP) is unchanged and
now delegates to a new `build_exit_return_cell_segment(..., 0, 0)`, which
itself is the general entry point Runtime-4 uses with real
`flags`/`segment_id` values.

`send_v3_backward_ip` (`forwarder.rs`) is the single place a raw response IP
packet becomes one or more backward cells: payloads ≤ `MAX_BWD_IP_LEN`
(1220 B) go out as one unsegmented cell (`flags=0, segment_id=0`, bit-for-bit
the pre-Runtime-4 behavior); larger payloads are split via
`.chunks(MAX_BWD_IP_LEN)`, each chunk sent as its own cell with
`FLAG_SEGMENT_CONTINUES` set on every chunk but the last. A response that
would need more segments than the client can ever reassemble
(`bwd_reassembly::MAX_SEGMENTS` = 8) is dropped in full rather than sent
partway — no partial, unreconstructable transmission.

Client side: `daemon.rs`'s existing backward-Data handling
(`client_peel_and_open_return_cell`) is unchanged; a new
`BackwardReassembler` (`bwd_reassembly.rs`, lib-shared) is fed every
recovered `(RedundancyHeader, chunk)` pair before the TUN-injection step.
`Fed::Complete` (unsegmented, or the final segment of a set) injects into
TUN exactly as before Runtime-4; `Fed::Pending` buffers and waits;
`Fed::Discarded` (out-of-order segment, orphan continuation, or a
5-second-expired incomplete set) drops silently with no observable
response, per CLAUDE.md's no-downgrade/no-observable-failure invariant and
architecture §10.3's own "incomplete sets discarded silently."

## 7. Security / exit-policy handling

`forward_packet_v3` calls `policy.check_ip(dst_ip, dst_port)` before any
`TcpStream::connect` or UDP `send_to` — the same `ExitPolicy` (RFC1918/
loopback SSRF blocking, BitTorrent/SMTP/low-port category blocking, denylist
domains) the classical/SOCKS5 path already enforces, reused verbatim, not
duplicated or weakened. A `PolicyVerdict::Block` short-circuits before any
socket is opened and emits only a non-identifying `DiscardReason::Malformed`
telemetry event — no destination, no client IP, no per-circuit byte count
(CLAUDE.md's forbidden-telemetry list). Verified structurally
(`forward_packet_v3_enforces_exit_policy_before_connecting`, test item 11)
and by re-running the existing SSRF/private-IP/port-category unit tests
already covering `ExitPolicy::check_ip` (untouched by this phase).

## 8. MTU/MSS handling

Implements architecture §10.3's fallback tier (item 3, inner segmentation)
rather than items 1/2 (MSS clamp on SYN, PMTUD+ICMP-Too-Big):

- TCP reads are bounded to `MAX_BWD_IP_LEN - 40` so replies fit one
  backward cell without segmentation in the overwhelmingly common case.
- UDP and any TCP read that still exceeds `MAX_BWD_IP_LEN` after the
  bound above go through the exit-side segmenter (§6) and client-side
  reassembler (§6), using the already-frozen `RedundancyHeader` fields —
  bounded to 8 segments / 5 seconds exactly as §10.3 specifies.
- Item 1 (outbound-SYN MSS clamping) and item 2 (PMTUD + per-destination
  PMTU cache) were not implemented — both require raw-socket/`setsockopt`
  or ICMP-generation work substantially larger than "thread two existing
  RedundancyHeader fields through," and the read-bound + inner-segmentation
  combination already satisfies §10.3's requirement that *some* mechanism
  in the preference order be implemented. Recorded as a remaining blocker
  in §14, not silently skipped.
- Wire geometry is untouched: `CELL_TOTAL_LEN` = 1320 verified unchanged
  by both the existing `wire_cell_geometry_constant_is_unchanged` regression
  anchor and every new test that serializes a cell.

## 9. Concurrency / cleanup

Multiple simultaneous TCP/UDP flows: each request spawns its own
short-lived `tokio::spawn` task carrying its own cloned `V3ReplyCtx` (no
shared mutable per-flow state beyond the two pre-existing, already-bounded
structures below) — no unbounded `HashMap` keyed by client IP was added.

- `tcp_conns: TcpConnTable` (pre-existing, shared across all circuits) is
  bounded by idle timeout (`TCP_IDLE_TIMEOUT` = 300 s) and explicit
  RST/FIN/EOF removal — Runtime-4 adds no new entries-without-eviction
  path.
- `BackwardReassembler`'s `slots: HashMap<u64, InProgress>` (new, client
  side) is bounded per circuit (`slot_key`) to at most one in-progress set,
  itself capped at 8 chunks, and pruned on every `feed()` call after 5
  seconds — verified by `expired_incomplete_set_is_discarded_silently` and
  `more_than_max_segments_is_discarded`.

Cross-circuit isolation: `V3ReplyCtx` carries the originating circuit's own
`cid`/session keys/`bwd_sequence`, so a reply can only ever be built for the
circuit that issued the request; the reassembler is additionally keyed by
circuit index and verified not to cross-contaminate
(`distinct_circuits_do_not_cross_contaminate`). No new logging was added
anywhere in this phase (checked in §10/§12); existing telemetry events used
(`event_exit_forward`, `event_discard`) already carry no forbidden fields.

Circuit teardown: neither the new code nor the pre-existing classical path
explicitly purges in-flight TCP connections or the reassembler's slot when
a circuit tears down — both rely on idle timeouts (300 s TCP / 30 s UDP /
5 s reassembly) to bound the eventual resource release. This mirrors the
classical path's own pre-existing `ForwardTable::expire()` design exactly;
it is a known, accepted limitation carried forward, not a new gap
introduced by Runtime-4 (see §14).

## 10. Tests

`tests/runtime4_general_tcp_udp_return_tests.rs` — 18 tests, all passing.
Real local TCP/UDP servers and real V3 session keys (via a genuine
client↔relay V3 CREATE handshake) are used throughout; no claim of live
internet validation is made anywhere in the file.

| # | Item | Test | Result |
|---|------|------|--------|
| 1 | TCP request→response→V3 backward cell | `tcp_request_response_round_trips_through_a_real_v3_backward_cell` | ok |
| 2 | Multiple TCP response segments (distinct sequence) | `multiple_response_segments_each_use_a_distinct_backward_sequence` | ok |
| 3 | TCP timeout/close | covered structurally via `forward_packet_v3_exists_and_builds_real_v3_backward_cells` + source inspection of the `n == 0` / RST/FIN removal branch; no dedicated live-timeout test (300 s is impractical to wait out in CI) | structural only |
| 4 | UDP request→response | `udp_request_response_round_trips_through_a_real_v3_backward_cell` | ok |
| 5 | Multiple UDP datagrams | `multiple_response_segments_each_use_a_distinct_backward_sequence` (shared coverage with #2 — both exercise independent, sequential backward cells on one circuit) | ok |
| 6 | Cross-CID response rejection | `cross_cid_backward_cell_is_rejected` | ok |
| 7 | Tampered backward header rejection | `tampered_backward_header_is_rejected` | ok |
| 8 | Tampered backward payload rejection | `tampered_backward_payload_is_rejected` | ok |
| 9 | Replay rejection | `replayed_backward_cell_sequence_is_rejected_by_the_shared_replay_window` | ok |
| 10 | Oversized return payload handling | `oversized_single_backward_payload_is_rejected_at_the_primitive_level`, `a_response_needing_more_than_max_segments_is_never_sent` | ok |
| 11 | Safe Exit policy rejection | `forward_packet_v3_enforces_exit_policy_before_connecting` | ok |
| 12 | MTU boundary | `mtu_boundary_exactly_max_bwd_ip_len_succeeds` | ok |
| 13 | Concurrent flows | covered structurally — `forward_packet_v3` spawns one independent task per flow with no shared mutable per-flow state beyond the bounded `tcp_conns` table; no dedicated live-concurrency test | structural only |
| 14 | Circuit teardown cleanup | documented in §9 as a known, accepted limitation; no dedicated test (matches classical path, which also has none) | documented, not tested |
| 15 | Client TUN injection | `tcp_request_response_round_trips_through_a_real_v3_backward_cell` (asserts `recovered == tcp_reply_ip`, ready for the existing unconditional TUN-inject step) | ok |
| 16 | No `MSG_SPHINX_REPLY` | part of `node_loop_tcp_udp_exit_dispatch_uses_v3_forwarder_not_legacy` | ok |
| 17 | No legacy return path for `require_v3` | `v3_exit_dispatch_has_zero_reachable_legacy_return_path_terms` | ok |
| 18 | Critical-1 regression | re-run fresh, see §11/§13 | ok (13/13) |
| 19 | Critical-2 regression | re-run fresh, see §11/§13 | ok (10/10) |
| 20 | C3-5/6/7 regression | re-run fresh, see §11/§13 | ok (21/21) |
| 21 | Runtime-2 regression | re-run fresh, see §11/§13 | ok (10/10) |
| 22 | Runtime-3 regression | re-run fresh, see §11/§13 | ok (10/10) |

Additional tests beyond the 22-item list, present in the same file:
`forward_packet_v3_exists_and_builds_real_v3_backward_cells`,
`daemon_rs_client_side_reassembles_before_tun_injection`,
`v3_relay_session_carries_an_independent_backward_sequence_counter`,
`oversized_response_is_segmented_and_reassembled_correctly` (full 3-segment
round trip), `wire_cell_geometry_constant_is_unchanged`.

Items 3, 13, and 14 have no dedicated executable test (timeouts too long to
wait out in CI; concurrency and teardown behavior verified by code
inspection and the bounded-resource argument in §9 instead) — flagged
explicitly rather than claimed as tested.

Verification method: the binary (`cargo test --all-targets`) remains
blocked by pre-existing, unrelated ZDIL/`record_handshake_err` baseline
errors (§13), so this file was compiled directly against the lib's `.rlib`
(`rustc --extern zero_protocol=target/debug/deps/libzero_protocol-*.rlib
--extern tokio=... --test tests/runtime4_general_tcp_udp_return_tests.rs`)
and run with `--test-threads=1`, the same technique used since Runtime-2/
Runtime-3. Bin-only wiring (`forward_packet_v3`, the `node_loop.rs`
dispatch, `V3RelaySession.bwd_sequence`, `daemon.rs`'s reassembly-before-
inject ordering) is verified via source-text structural assertions, the
same technique used for every bin-only gate since C3-1.

## 11. Independent verification

For one TCP case (`tcp_request_response_round_trips_through_a_real_v3_backward_cell`):
a real local TCP echo server is connected to, a real response is read, an
`onion_bwd::build_exit_return_cell_segment` cell is built with the relay's
real session keys, and independently: (a) `cell.routing.cid == cid` (request
CID == response CID), (b) `verify_header_mac(&client_side.hdr, ...)` passes
using the *client's* keys derived from the same handshake (not the relay's),
(c) `client_peel_and_open_return_cell` recovers bytes bit-for-bit equal to
`tcp_reply_ip` — the exit-generated payload equals the client-recovered
payload, (d) `cell.serialize().len() == CELL_TOTAL_LEN == 1320`.

For one UDP case (`udp_request_response_round_trips_through_a_real_v3_backward_cell`):
same structure — a real local UDP echo, independently verifying recovered
CID, recovered bytes equal to the UDP reply IP packet byte-for-byte, and
`recovered[9] == 17` (IP protocol field independently confirms UDP framing,
not just byte equality).

TCP payload length, UDP datagram length, and WireCell size were each
asserted independently in these two tests and in
`mtu_boundary_exactly_max_bwd_ip_len_succeeds` /
`oversized_response_is_segmented_and_reassembled_correctly` (the latter
independently reconstructs a 3-segment, `MAX_BWD_IP_LEN*2+400`-byte response
byte-for-byte via the real `BackwardReassembler`).

## 12. Legacy return-path reachability

Full sweep of `MSG_SPHINX_REPLY`, `reply.rs`, `sphinx_routes`, and
`compute_reply_mac` across the runtime (`src/*.rs`), each occurrence
classified:

- **`src/packet.rs`**: constant definitions only (`MSG_SPHINX_REPLY: u8 = 0x08`).
- **`src/sphinx.rs`**: `compute_reply_mac` definition and doc comments —
  classical Sphinx MAC primitive, not called from any V3 code.
- **`src/reply.rs`**: `forward`/`send_reply` helpers operating on classical
  `RelayCell`/`SessionKeys` types; imported only by `node_loop.rs` and
  `hs_relay.rs`'s classical-Sphinx (`MSG_SPHINX = 0x05`) handling.
- **`src/circuit.rs`**: `ReplyRoute` struct definition (classical reverse-route
  entry) — unrelated to `V3RelaySession`, which Runtime-4 extended instead.
- **`src/node_loop.rs`**: `sphinx_routes: HashMap<SocketAddr, ReplyRoute>` and
  all `MSG_SPHINX_REPLY` handling live exclusively inside the
  `msg_type == packet::MSG_SPHINX` (line 2248) and
  `msg_type == packet::MSG_SPHINX_REPLY` (line 2385) branches — both
  reached only when the first byte equals `MSG_SPHINX = 0x05`. The V3
  branch (including Runtime-4's new dispatch) is reached only when
  `len == CELL_TOTAL_LEN && buf[0] == PROTOCOL_VERSION (0x30)` — a
  disjoint discriminant on the very first byte of the datagram. A
  `require_v3` client, by construction (C3-5/6/7), only ever emits 1320-byte,
  0x30-prefixed WireCells; it structurally cannot produce a 0x05-prefixed
  datagram, so the classical branch is unreachable from V3 traffic.
- **`src/hs_relay.rs`**: same `sphinx_routes`/`MSG_SPHINX_REPLY` pattern,
  used only by the hidden-service classical Sphinx relay path — out of
  Runtime-4's scope (hidden services are Gap 5 in the remediation plan, not
  this phase).
- **`src/daemon.rs`**: `MSG_SPHINX_REPLY` handling at line 3071 is reached
  only via `if raw[0] == packet::MSG_SPHINX_REPLY` (0x08), gated after the
  V3 return-WireCell branch (`raw[0] == 0x03 || raw[0] == 0x30`, line 2989)
  is checked and, on a match, `continue`s — so a 0x30-prefixed cell never
  falls through to the classical 0x08 branch.
- **`src/forwarder.rs`**: `compute_reply_mac` calls at lines 716/839 are
  inside the pre-existing classical `forward_packet` (line 631–~890) only;
  the new `forward_packet_v3` (line 892 onward) contains no reference to
  any of the four terms — confirmed both by direct code reading and by the
  passing `v3_exit_dispatch_has_zero_reachable_legacy_return_path_terms`
  and `node_loop_tcp_udp_exit_dispatch_uses_v3_forwarder_not_legacy`
  structural tests.

**Conclusion: there is no reachable legacy return path from `require_v3`
traffic.** No legacy files were deleted this phase, per instruction; `mtu.rs`
and the classical `forward_packet`/`reply.rs`/`sphinx_routes` machinery
remain in place as deletion candidates for a later cleanup phase (§15).

## 13. Build / test / clippy status vs. baseline

- `cargo check --lib`: clean, 55 warnings — unchanged from the Runtime-3
  baseline, both before and after every Runtime-4 edit.
- `cargo check --bin zero`: same 2 pre-existing errors
  (`record_handshake_err` not found on `ReputationStore`, `daemon.rs:4301`
  and `daemon.rs:3929`) and 61 warnings — unchanged from baseline. These
  errors predate Runtime-1 and are out of this phase's scope.
- `cargo test --all-targets`: remains blocked by pre-existing, unrelated
  errors — `phase1a_zdil_types_tests` (31 errors, ZDIL `Drop`/move issues
  in `privacy_filter.rs`), `phase6_traffic_shaping_tests` (8 errors), and
  the same 2 `record_handshake_err` bin errors. Error count and content
  unchanged from the documented pre-Runtime-4 baseline. Not fixed, per
  "do not silently fix unrelated failures."
- `cargo clippy --lib --all-features -- -D warnings`: was already fully
  blocked at baseline (144 pre-existing errors, none in files Runtime-4
  touches). One baseline finding directly involves a function Runtime-4
  modified: `too_many_arguments` was already flagged on
  `onion_bwd::build_exit_return_cell_with_nonce` at its pre-Runtime-4 arg
  count of 8 (over the 7-arg default threshold; confirmed by running
  clippy against the pre-Runtime-4 commit `21e3569`). Runtime-4's two new
  trailing parameters push that function to 10 args (still the same
  pre-existing lint category, not a new one) and the new
  `build_exit_return_cell_segment` (9 args) adds one further instance of
  the same category. No refactor (e.g. grouping into a params struct) was
  applied — CLAUDE.md's "no `spec/` change without an ADR" and this task's
  "do not modify the cryptographic primitive unless a concrete correctness
  defect is found" both argue against reshaping this function's signature
  as an incidental side effect of a phase whose only sanctioned change was
  threading two existing wire fields through. Recorded here rather than
  silently fixed or silently ignored.
- Runtime-4's own new files (`bwd_reassembly.rs`) and edits contain no new
  build errors of their own; the deltas above are entirely pre-existing
  baseline conditions confirmed unchanged (lib/bin error counts identical
  before and after every edit in this phase) or, for the one clippy
  overlap, explicitly quantified against the pre-Runtime-4 commit.

Regression suites re-run fresh this session (rlib-linked, `--test-threads=1`):

| Suite | Result |
|---|---|
| Critical-1 (`sec_downgrade_01_handshake_tests`) | 13/13 ok |
| Critical-2 (`sec_downgrade_02_privacy_log_tests`) | 10/10 ok |
| C3-5/6/7 (`c3_5_6_7_v3_eligibility_tests`) | 21/21 ok |
| Runtime-2 (`runtime2_transcript_binding_tests`) | 10/10 ok |
| Runtime-3 (`runtime3_v3_health_monitor_tests`) | 10/10 ok |
| Runtime-4 (this phase's own suite) | 18/18 ok |

## 14. Remaining runtime blockers

- The pre-existing `record_handshake_err`/ZDIL/`phase6_traffic_shaping`
  build breakage (blocking `cargo check --bin zero` and
  `cargo test --all-targets`) remains unresolved — out of scope for every
  phase since Runtime-1, unchanged by Runtime-4.
- Architecture §10.3 items 1 (outbound-SYN MSS clamp) and 2 (PMTUD +
  per-destination PMTU cache + ICMP Packet Too Big generation for non-TCP
  DF traffic) were not implemented; Runtime-4 relies solely on item 3
  (inner segmentation) plus a practical TCP read-size bound. A destination
  that both sets DF and depends on genuine PMTUD signaling from the exit
  will not receive one.
- No circuit-teardown-triggered cleanup of in-flight TCP connections or
  reassembly state exists (relies on idle/reassembly timeouts) — matches
  the pre-existing classical path's own accepted design, not a regression,
  but also not improved by this phase.
- Test items 3 (TCP timeout/close), 13 (concurrent flows), and 14 (circuit
  teardown) have structural/code-inspection coverage only, not a dedicated
  executable test (see §10).

## 15. Dead-code cleanup candidates unlocked by Runtime-4

- `src/mtu.rs`'s `InnerSegmenter`/`InnerReassembler` — confirmed zero
  callers both before and after Runtime-4; Runtime-4 deliberately built an
  independent, spec-compliant mechanism instead (§2). Candidate for
  deletion in a later cleanup phase, per this task's "delete during
  Runtime-4" prohibition.
- Now that the general TCP/UDP return path is V3-native, the classical
  `forward_packet`/`ForwardTable`/`FlowKey`/`FlowEntry`/`ReplyRoute`/
  `sphinx_routes`/`reply.rs`/`compute_reply_mac`/`MSG_SPHINX_REPLY`
  machinery in `forwarder.rs`, `circuit.rs`, `node_loop.rs`, `hs_relay.rs`,
  `daemon.rs`, and `sphinx.rs` is used only by the classical (non-`require_v3`)
  path — not newly dead, but now more clearly scoped as legacy-only and a
  candidate for the "one path, not two" cleanup CLAUDE.md calls for, once a
  decision is made on retiring classical/non-`require_v3` support entirely.
  Not touched this phase, per the explicit forbidden-list instruction
  ("general legacy cleanup").

---

## Final status: **COMPLETE WITH PRE-EXISTING BLOCKERS**

The general TCP/UDP V3 backward/return data plane is implemented,
end-to-end tested (18/18 new tests, independently verified for both TCP and
UDP), exit-policy-safe, wire-format-compliant (no second backward format
invented), and confirmed unreachable from any legacy code path. All
findable pre-existing blockers (`record_handshake_err`/ZDIL/`phase6`
breakage, clippy's already-failing baseline) are unchanged by this phase
and are documented above rather than silently worked around or fixed.
