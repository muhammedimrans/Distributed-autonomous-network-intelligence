# Circuit Construction and EXTEND/EXTENDED

> **Correction (post-publication verification)**: an earlier version of this document, written from ADR 0028's text alone, stated that relay-mediated EXTEND/EXTENDED dispatch "is not implemented" and that the client "dials every hop directly." **That was incorrect as of commit `cd3ffaf` ("Implement ADR 0028 relay-mediated EXTEND/EXTENDED and add fail-closed test suite"), which lands after the ADR and is present in the current `HEAD`.** The earlier research read only the ADR's own "not yet implemented" framing and did not check subsequent git history for a follow-up implementation commit. This version is corrected from direct, independently re-verified source reading (`daemon.rs`, `node_loop.rs`) and a real, passing, live multi-process test run (`tests/adr0028_extend_fail_closed_tests.rs`, 16/16 checks pass against real spawned relay processes). See `zero_features/DOCUMENTATION_AUDIT.md` for the full correction record. A **different, real** privacy gap was found during this re-verification — the L3 NAT-punch IP exposure — and has since been **fixed and re-validated with real multi-process tests**; see "Known Limitations" below.

## What It Is

The mechanism by which a client builds a multi-hop path through the network, telescoping one hop at a time exactly as `spec/handshake.md` §2 specifies: the client dials only the Guard directly; every subsequent hop (Mix1, Mix2, Exit) is reached via a relay-mediated `EXTEND` (`0x02`) / `EXTENDED` (`0x82`) exchange, where the *previous* relay in the chain — not the client — resolves the next hop's identity and opens the connection to it. ADR 0028 defines how the extending relay learns which physical node to dial next: a 32-byte `next_hop_fingerprint` field carried inside the `EXTEND` payload, resolved only against the extending relay's own locally verified consensus. This mechanism, including the relay-side dispatch, is **implemented and verified working** in the current codebase.

## Why Zero Protocol Uses It

Relay-mediated extension is the entire point of onion routing's hop-isolation property: hop 2 should learn about hop 3 only from hop 1 relaying an already-onion-encrypted EXTEND, never directly from the client. This is what lets Mix1, Mix2, and Exit avoid ever learning the client's real IP address.

## Why It Matters for Privacy

With relay-mediated EXTEND correctly wired in (confirmed below), Mix and Exit relays learn only their immediate upstream/downstream neighbor — never the client's real address — for the `CREATE`/`EXTEND` handshake path itself. **However**, this document's re-verification found a **separate, still-active mechanism** that undermines this property for a specific case: see "Known Limitations."

## Advantages

- No new wire message type or cell-geometry change — ADR 0028 reuses `EXTEND`'s existing 39 bytes of padding, splitting it into `next_hop_fingerprint` (32B, a BLAKE2b-256 digest of the next hop's ML-DSA-65 identity key) plus 7 bytes reserved.
- The extending relay resolves the fingerprint only against its own locally verified consensus (`ConsensusIndex::resolve_fingerprint`) — never trusting a wire-supplied address — consistent with CLAUDE.md's relay-key-handling invariant.
- The relay "dumb-proxies" the client's own unmodified ephemeral handshake material toward the next hop, so the *client* — never the relay — ends up sharing session secrets with that hop; the relay only ever holds a link key to its immediate neighbor.

## Where It Is Used

Client (dials only the Guard; builds and sends each `EXTEND`); every intermediate relay (Guard, Mix1, Mix2 — each resolves the next hop and relays); Exit (never processes an `EXTEND` naming a further hop, since it has none).

## When It Is Used

At circuit-build time, once for the Guard leg (`CREATE`/`CREATED`) and once per subsequent hop (`EXTEND`/`EXTENDED`, mediated by the immediately-preceding relay). Also on circuit rebuild (the health-monitor-triggered path uses the identical `build_one_circuit_v3` function).

## Protocol Flow (verified, as actually implemented)

```
Client                    Guard                     Mix-1                    Mix-2 / Exit
  |                          |                          |                          |
  |------ CREATE (0x01) ---->|  (real UDP, client's own real IP visible here — by design)
  |<----- CREATED (0x81) ----|
  |                          |
  | build EXTEND, layered    |
  | under 0 established fwd  |
  | keys (Guard is the       |
  | terminal hop for THIS    |
  | EXTEND); next_hop_       |
  | fingerprint = Mix1's     |
  | BLAKE2b-256(ml_dsa65_pk) |
  |------ EXTEND (0x02) ---->|  (still sent to Guard's real address — client's only peer)
  |                          | TERMINAL: resolve fingerprint
  |                          | against Guard's OWN verified
  |                          | consensus (ConsensusIndex)
  |                          |------ CREATE (real UDP, Guard's own socket) ---------->|
  |                          |<----- CREATED ------------------------------------------|
  |                          | re-tag CreatedPayload as    (Mix1 never sees client's
  |                          | Extended, relay upstream     real IP — only Guard's)
  |<---- EXTENDED (0x82) ----|
  |                          |
  | client_complete():       |
  | derive session keys      |
  | with Mix1 directly       |
  | (still via Guard as      |
  | relay, onion-layered)    |
  |                          |
  | ... repeat for Mix2/Exit, each EXTEND now layered under BOTH               |
  |     Guard's and Mix1's fwd keys, so Mix1 (acting TRANSIT) just             |
  |     peels its own layer and forwards downstream — it never parses         |
  |     the EXTEND's contents, only Guard (or whichever relay is              |
  |     TERMINAL for that specific EXTEND) does.                              |
```

Source: `daemon.rs::build_one_circuit_v3` (client side, `src/daemon.rs:4727-4995`) and `node_loop.rs`'s `WirePacketType::Extend`/`Extended` dispatch (relay side, `src/node_loop.rs:1935-2230`, TRANSIT vs. TERMINAL branching at line 1964).

## Traffic Lifecycle

Control-plane, circuit-establishment traffic. Happens once per hop at circuit build (or rebuild) time, strictly before any application data traverses that hop.

## Cryptography

Each `EXTEND` is layered under every already-established hop's Adiantum forward key via `onion_fwd::build_client_extend_payload` (reusing the same onion-peeling primitives as data cells — no new crypto). `EXTENDED` responses are layered back via `onion_bwd::build_extended_return_cell`/`client_peel_extended_cell`. The link key between an extending relay and the resolved next hop is a static-ECDH `derive_link_hdr_key(node_sk, next_hop_x25519_pk, ...)` — deliberately **never** the client's own session secrets with that hop ("Guard never learns Mix1 session secrets," per ADR 0028 §10 item 10, upheld: the relay only dumb-proxies the client's *original* ephemeral `CreatePayload* fields unmodified).

## Security Properties

- **Real hop isolation for the handshake path**: verified by a live multi-process test (`tests/adr0028_extend_fail_closed_tests.rs`) in which the client's socket only ever exchanges packets with the Guard's address; Mix1/Mix2 are dialed by the Guard/Mix1's own sockets respectively, using addresses resolved from their own locally-verified consensus, never supplied by the client on the wire.
- **Consensus-sourced next-hop resolution**: unknown, revoked, or malformed fingerprints fail closed (tests: `1_unknown_next_hop_fingerprint`, `2_revoked_next_hop`, `5_forged_fingerprint`).
- **Fail-closed on downstream failure**: unreachable next hop, handshake timeout, or downstream handshake failure all fail closed without partial/inconsistent state (tests: `9_downstream_unavailable`, `partial_state_cleanup_after_downstream_unavailable`, `10_downstream_handshake_failure`, `11_extension_timeout`).
- **Data-gating**: application data cannot transit a hop before its `EXTENDED` completes (tests: `data_before_extended_must_not_forward` / `data_after_extended_may_forward`).
- **Replay/binding protection inherited, not reinvented**: wrong-circuit, wrong-hop, replayed, and duplicate-concurrent `EXTEND` attempts all fail closed (tests: `6_replayed_extend`, `7_wrong_circuit`, `8_wrong_hop`, `12_duplicate_concurrent_extend`, `13_malformed_extend`).

## Failure Behavior

Every failure mode listed above resolves to a silent discard or a failed circuit build — no distinguishable error response, per CLAUDE.md's "no observable response to a cryptographic or protocol failure" rule and ADR 0028 §14.

## Performance / Cost Considerations

Telescoping is inherently one additional network round trip per hop compared to a (privacy-violating) direct-dial-every-hop scheme, since each `EXTEND` must complete before the next one can be layered correctly. No numerical latency data is present in the repository. A documented, accepted limitation for the dev/test topology: the extending relay's own inbound dispatch is blocked for up to the dial timeout (5s) while awaiting the downstream `CREATED` — noted in `node_loop.rs`'s own comments as "acceptable for this task's dev/test topology, not a production concurrency model."

## Configuration

`require_v3` (daemon config) — when set, circuit build and rebuild both exclusively use `build_one_circuit_v3` (the telescoped path); the legacy per-hop-direct-dial builder (`build_one_circuit`) is never selected under `require_v3`.

## Production Status

**Implemented and verified working** for the `CREATE`/`EXTEND`/`EXTENDED` handshake-establishment path, under `require_v3`. Confirmed via direct source reading and a real, currently-passing, real-process multi-hop integration test (16/16 checks, run against genuinely spawned `admin-da`, `trust-anchor` ×2, `guard`, `mix1`, `mix2` processes with real descriptor submission and real consensus).

**Now independently confirmed for the full 4-hop (Guard→Mix1→Mix2→Exit) forward-application-traffic path with dedicated evidence.** The ADR 0028 fail-closed suite's spawned topology (Guard+Mix1+Mix2, no Exit) remains scoped to handshake-layer fail-closed properties. Real, end-to-end, Exit-inclusive evidence now exists in `tests/l3_nat_punch_real_traffic_test.rs`, added while validating the NAT-punch-scope fix below: a real 7-process topology (PG-5 authority chain + real Guard/Mix1/Mix2/Exit `zero node` processes) with the client running at **privacy level 3** and `ZERO_REQUIRE_V3=1` — real 4-hop circuit build (`Circuit[0] built (4 hops)` × 3 multipath circuits), real VPN connect, and a real SOCKS5 CONNECT round trip through the real Exit to a real local HTTP target, with the response body's distinguishing marker verified byte-for-byte. This satisfies the "final 4-node V3 testnet" evidence this project's task tracking had left open, and does so specifically at the privacy level (L3) where the client's own NAT/STUN path is active.

## Tests and Validation

`tests/adr0028_extend_fail_closed_tests.rs`, single entry point `adr0028_extend_fail_closed_suite` (internally runs 16 named checks against one real multi-process topology): `1_unknown_next_hop_fingerprint`, `2_revoked_next_hop`, `3_stale_consensus`, `4_expired_consensus_gate_confirmed_shared_with_create`, `5_forged_fingerprint`, `6_replayed_extend`, `7_wrong_circuit`, `8_wrong_hop`, `9_downstream_unavailable`, `partial_state_cleanup_after_downstream_unavailable`, `10_downstream_handshake_failure`, `11_extension_timeout`, `12_duplicate_concurrent_extend`, `13_malformed_extend`, `data_before_extended_must_not_forward`, `data_after_extended_may_forward`, plus `_harness_positive_control_extend_baseline_works` (the real, working, positive-path proof all the negative tests are meaningful against). All 16 confirmed passing by direct re-run during this correction (58.7s, real process spawn, real loopback-alias IPs, real HTTP descriptor submission, real consensus verification), and re-confirmed passing again after the NAT-punch-scope fix below. Also: `daemon::nat_punch_scope_tests` (`src/daemon.rs`, `cargo test --bin zero`, 4 tests) and `tests/l3_nat_punch_real_traffic_test.rs` (real 7-process, L3, 4-hop circuit + real traffic) — see "Known Limitations / Gaps" for what these prove.

## Source Code

- `src/daemon.rs:4727-4995` — `build_one_circuit_v3` (client-side telescoping: Guard `CREATE`, then one `EXTEND`/`EXTENDED` round trip per subsequent hop, each layered under only the already-established hops' forward keys).
- `src/node_loop.rs:1935-2230` — relay-side `Extend`/`Extended` dispatch: TRANSIT (peel-and-forward-downstream) vs. TERMINAL (resolve fingerprint, dial next hop for real, relay back as `Extended`) branching on `sess.downstream.is_some()`.
- `src/consensus_index.rs` — `ConsensusIndex::resolve_fingerprint`, the retained fingerprint→`RemoteNode` table ADR 0028 §16 identified as the concrete missing piece (`node_loop.rs`'s previously-discarded `fetch_nodes()` result).
- `src/circuit.rs` — `V3RelaySession.downstream`/`downstream_cid`/`downstream_k_hdr`, now genuinely populated (not always-`None` as the pre-implementation ADR text described).
- `src/onion_fwd.rs` / `src/onion_bwd.rs` — `build_client_extend_payload`, `build_extended_return_cell`, `client_peel_extended_cell`.
- `src/handshake_codec.rs` — `next_hop_fingerprint` field on `CreatePayload`, split-padding encode/decode.

## Related ADRs / Documentation

`document/decisions/0028-extend-next-hop-identity.md` — describes the wire mechanism and, at the time it was written, explicitly non-goals'd implementation ("a separate, future task"). That follow-up implementation has since landed (commit `cd3ffaf`); read the ADR for the wire-format rationale, but do not read its "not yet implemented" framing as still describing current `HEAD` — it describes the state at the ADR's own commit, not the branch's current state.

## Known Limitations / Gaps

**Fixed (2026-09-02): the L3 NAT-punch IP-exposure gap.** `daemon.rs::build_one_circuit_v3` used to call `crate::nat::punch_circuit(&socket, &hop_addrs)` with `hop_addrs` collected from every hop in the circuit — including Mix1, Mix2, and Exit — whenever `needs_stun` was true (`level_u8 >= 3`, i.e. privacy level L3, the highest/default privacy tier). `punch_circuit` sent real UDP packets (`MSG_PUNCH`, `0x10`) directly from the client's own socket to every one of those addresses, 5 packets each at a 50ms interval, independent of the telescoped handshake. The relay side always silently dropped `MSG_PUNCH` on receipt (`node_loop.rs:1787-1789`, no processing, no reply), but the leak did not depend on what the relay's software did with the packet: a UDP datagram bearing the client's real source address physically reached Mix1's, Mix2's, and the Exit's network interface — observable by that relay's operator, hosting provider, or any on-path network observer — directly contradicting the anonymity table ADR 0028 §5 states as the property being restored ("Mix 1... not the client's real address").

Root cause: this was a leftover from the pre-telescoping design (the legacy `build_one_circuit`/`build_one_circuit_tls` builders genuinely dial every hop directly, so punching every hop is correct *there*) that was copy-pasted into `build_one_circuit_v3` and never updated when relay-mediated telescoping replaced direct-dial for the V3 path.

**Fix**: a new pure helper, `daemon::nat_punch_targets_v3(path: &CircuitPath) -> Vec<SocketAddr>` (`daemon.rs`, immediately above `build_one_circuit_v3`), returns only `path.hops[0].address` (the Guard) regardless of circuit length. `build_one_circuit_v3`'s `needs_stun` branch now calls this helper instead of collecting every hop. No wire format, cryptography, ADR 0028 fingerprint format, or payment behavior changed — this is a client-side NAT-punch target-list change only.

**Test evidence**: `daemon::nat_punch_scope_tests` (in `src/daemon.rs`, run via `cargo test --bin zero`) — 4 tests, written before the fix existed (they failed to compile against the not-yet-created helper), all passing after: `punch_targets_are_guard_only_for_two_through_four_hop_paths` (pure, 2-4 hop paths), `empty_path_yields_no_punch_targets_without_panic` (defensive), `real_udp_punch_reaches_only_guard_never_mix_or_exit` (real UDP sockets standing in for Guard/Mix1/Mix2/Exit — proves the Guard receives the real `MSG_PUNCH` traffic and Mix1/Mix2/Exit receive nothing, using the actual `nat::punch_circuit` function), `guard_unreachable_fails_closed_no_silent_fallback` (real socket, confirms the pre-existing fail-closed property of `client_handshake_v3` is unaffected). Separately, `tests/l3_nat_punch_real_traffic_test.rs` brings up a real 7-process topology (PG-5 authority chain + real Guard/Mix1/Mix2/Exit) and runs the client at **privacy level 3** (the level that actually triggers `needs_stun`/NAT-punch) with `ZERO_REQUIRE_V3=1`: real 4-hop circuit build, real VPN connect, and a real SOCKS5 round trip through the real Exit to a real local HTTP target — PASS on all counts, confirming the fix does not regress circuit establishment or application traffic. The existing 16-check `tests/adr0028_extend_fail_closed_tests.rs` suite and the existing L2 `tests/pg5_v3_real_traffic_test.rs` (3/3 runs) were also re-run clean after the fix.

Secondary, lower-severity observation made during the original re-verification (not acted on, noted for completeness): `node_loop.rs:1971-1974` contains an `eprintln!` inside the `Extend`/`Extended` packet-dispatch branch (the TRANSIT peel-failure arm) — this is inside a packet-handling hot path and should be reviewed against CLAUDE.md's "no logging in packet-handling hot paths" rule in a future pass, similar to the B′ hot-path logging regression caught and fixed earlier in this project's history.

Secondary, lower-severity observations made during this re-verification (not acted on, noted for completeness): `node_loop.rs:1971-1974` contains an `eprintln!` inside the `Extend`/`Extended` packet-dispatch branch (the TRANSIT peel-failure arm) — this is inside a packet-handling hot path and should be reviewed against CLAUDE.md's "no logging in packet-handling hot paths" rule in a future pass, similar to the B′ hot-path logging regression caught and fixed earlier in this project's history.
