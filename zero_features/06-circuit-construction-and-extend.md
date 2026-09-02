# Circuit Construction and EXTEND/EXTENDED

> **Correction (post-publication verification)**: an earlier version of this document, written from ADR 0028's text alone, stated that relay-mediated EXTEND/EXTENDED dispatch "is not implemented" and that the client "dials every hop directly." **That was incorrect as of commit `cd3ffaf` ("Implement ADR 0028 relay-mediated EXTEND/EXTENDED and add fail-closed test suite"), which lands after the ADR and is present in the current `HEAD`.** The earlier research read only the ADR's own "not yet implemented" framing and did not check subsequent git history for a follow-up implementation commit. This version is corrected from direct, independently re-verified source reading (`daemon.rs`, `node_loop.rs`) and a real, passing, live multi-process test run (`tests/adr0028_extend_fail_closed_tests.rs`, 16/16 checks pass against real spawned relay processes). See `zero_features/DOCUMENTATION_AUDIT.md` for the full correction record. A **different, real, currently-unfixed** privacy gap was found during this re-verification — see "Known Limitations" below; it is not the same issue the earlier text described.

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

**Not yet independently confirmed for the full 4-hop (Guard→Mix1→Mix2→Exit) forward-application-traffic path with dedicated evidence** — the existing ADR 0028 test suite's spawned topology is Guard+Mix1+Mix2 (three relays; no Exit process in that specific file) and is scoped to the fail-closed *handshake*-layer properties, not an end-to-end 4-hop forward-data-plane proof. A dedicated "final 4-node V3 testnet" task for that specific full-topology evidence remains open in this project's own task tracking as of this writing — this is a coverage gap in *test breadth*, not a known implementation defect; §211 of this project's B′ work already demonstrated a real 3-hop (Guard/Mix/Exit) circuit carrying real forward/backward application traffic and B′ payment traffic together, which is strong circumstantial evidence the full path works, but that was a separate validation pass with a different focus (payments), not a dedicated EXTEND/telescoping proof for 4 hops.

## Tests and Validation

`tests/adr0028_extend_fail_closed_tests.rs`, single entry point `adr0028_extend_fail_closed_suite` (internally runs 16 named checks against one real multi-process topology): `1_unknown_next_hop_fingerprint`, `2_revoked_next_hop`, `3_stale_consensus`, `4_expired_consensus_gate_confirmed_shared_with_create`, `5_forged_fingerprint`, `6_replayed_extend`, `7_wrong_circuit`, `8_wrong_hop`, `9_downstream_unavailable`, `partial_state_cleanup_after_downstream_unavailable`, `10_downstream_handshake_failure`, `11_extension_timeout`, `12_duplicate_concurrent_extend`, `13_malformed_extend`, `data_before_extended_must_not_forward`, `data_after_extended_may_forward`, plus `_harness_positive_control_extend_baseline_works` (the real, working, positive-path proof all the negative tests are meaningful against). All 16 confirmed passing by direct re-run during this correction (58.7s, real process spawn, real loopback-alias IPs, real HTTP descriptor submission, real consensus verification).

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

**A real, currently-unfixed privacy gap exists, but it is not the one originally reported.** `daemon.rs::build_one_circuit_v3` calls `crate::nat::punch_circuit(&socket, &hop_addrs)` (`daemon.rs:4765-4776`) whenever `needs_stun` is true, and `hop_addrs` is `path.hops.iter()...` — **every hop in the circuit, including Mix1, Mix2, and Exit**, not just the Guard. `punch_circuit` sends real UDP packets (`MSG_PUNCH`, `0x10`) directly from the client's own socket to every one of those addresses, 5 packets each at a 50ms interval, *before and independent of* the telescoped handshake. `needs_stun` is `level_u8 >= 3` at both call sites (`daemon.rs:815`, initial build, and `daemon.rs:2264`, circuit rebuild) — i.e., this fires at privacy level **L3, the highest/default privacy tier**, exactly where hop isolation matters most. The relay side silently drops `MSG_PUNCH` on receipt (`node_loop.rs:1787-1789`, no processing, no reply) — but the leak does not depend on what the relay's software does with the packet: a UDP datagram bearing the client's real source address physically arrives at Mix1's, Mix2's, and the Exit's network interface, observable by that relay's operator, hosting provider, or any on-path network observer near that relay, independent of the software layer. This directly contradicts the anonymity table ADR 0028 §5 itself states as the property being restored ("Mix 1... not the client's real address"). This appears to be a leftover from the pre-telescoping design (where punching every hop was necessary, since the client used to dial every hop directly) that was not updated when telescoping was implemented — the NAT-punch step and the handshake-telescoping step are two independent pieces of code that were not co-updated. See `SECURITY_MODEL.md` and `zero_features/DOCUMENTATION_AUDIT.md` for the full classification and recommended remediation; this document intentionally does not implement a fix, per the investigating task's explicit scope.

Secondary, lower-severity observations made during this re-verification (not acted on, noted for completeness): `node_loop.rs:1971-1974` contains an `eprintln!` inside the `Extend`/`Extended` packet-dispatch branch (the TRANSIT peel-failure arm) — this is inside a packet-handling hot path and should be reviewed against CLAUDE.md's "no logging in packet-handling hot paths" rule in a future pass, similar to the B′ hot-path logging regression caught and fixed earlier in this project's history.
