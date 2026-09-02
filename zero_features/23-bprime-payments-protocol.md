# B′ Payments — Protocol and Wire Integration

## What It Is

B′ (also written "B-prime", PAY-001 Rev 2) is a **non-revenue-bearing prototype** for a Guard-bound micropayment scheme, where a client incrementally "closes" small credit increments to its entry Guard over the course of a session, authenticated bilaterally (both client and Guard sign), with the actual wire messages defined in ADR 0027 (`BPRIME_INCREMENT_CLOSE` / `BPRIME_INCREMENT_ACK`, packet types `0x10`/`0x11`). This document covers the protocol/wire layer; see `24-bprime-accounting-and-redemption.md` for the accounting/treasury/redemption side and `PAYMENTS.md`/`BPRIME_PAYMENTS.md` for the full narrative including production-safety framing.

**The entire feature is compiled in only under the `payments_bprime` Cargo feature (not default), and is runtime-disabled by default even when compiled in** (`BPrimeConfig::enabled` defaults `false`). See "Production settlement gate" below — this is the single most important fact to state accurately about this feature.

## Why Zero Protocol Uses It

Running relay infrastructure costs real resources; B′ is a prototype for how clients might compensate their Guard for bandwidth without breaking the anonymity properties the rest of this document set describes (e.g., without the payment mechanism itself becoming a correlation channel).

## Why It Matters for Privacy

Naively, a payment mechanism is a natural place for privacy leaks to hide — a naive scheme might let a Guard link a client's payment identity across multiple Guards, or let the payment message itself carry client-IP/circuit-ID-adjacent metadata. B′'s credential derivation is specifically designed against this: `ADR 0027 §4` derives a **distinct** credential per Guard-stream via `HKDF-Expand(root_secret, label‖guard_fingerprint)`, never one session-wide credential reused across a client's simultaneously-open Guards (relevant at privacy level L3, which has 3 parallel circuits — see `15-privacy-levels-and-traffic-shaping.md`). Reusing one credential across Guards would let colluding Guards correlate "the same paying client is active on us simultaneously"; the per-Guard derivation closes that.

## Advantages

- Credential self-announcement folded into the first `CLOSE` (rather than a separate announce message) saves a round trip and is naturally self-correcting under packet loss.
- `CLOSE` is idempotent by construction — retries resend the identical, already-signed message rather than re-signing, so a lost `ACK` never causes double-charging (a retry landing on an already-accepted record returns `RejectedDuplicateNullifier`, treated as a successful, terminal outcome, not an error).
- `ACK` is explicitly informational-only, never authorization — the only durable acceptance record is the Guard's own pending-increment store, so a spoofed/malformed ACK can never fool a client into believing a payment succeeded when the Guard didn't actually record it (nor vice versa).

## Where It Is Used

Client (`ClientBridge` in `bprime_bridge.rs`), Guard (`GuardBridge`, dispatched from `node_loop.rs`'s `bprime_handle_increment_close`).

## When It Is Used

Per Guard-stream, whenever the client's P2 hybrid time-or-byte threshold fires (see `08-mixing-and-relay-forwarding.md`'s sibling concept — P2 is analogous logic applied to payment-increment closure, not cell mixing) — i.e., periodically during an active session with a Guard, not per-cell.

## Protocol Flow

```
Client (ClientBridge)                                Guard (GuardBridge / node_loop.rs)
  |                                                          |
  | P2 threshold fires (byte or time cap reached)            |
  | build + sign CLOSE (self-announce credential if first    |
  |   ever CLOSE on this Guard-stream)                       |
  |------------ BPRIME_INCREMENT_CLOSE (0x10) -------------->|
  |             (rides the circuit's authenticated hop-0      | bprime_handle_increment_close():
  |              V3 session, same key a DATA cell would use)  |   verify_header_mac, replay check
  |                                                            |   MUST terminate at hop_index==0,
  |                                                            |   MUST NOT be forwarded onward
  |                                                            |   verify_bilateral() signature check
  |                                                            |   route through acceptance::accept_increment
  |                                                            |     (never GuardPendingIncrementStore::accept
  |                                                            |      directly)
  |<----------- BPRIME_INCREMENT_ACK (0x11) ------------------|
  |   status: Accepted | RejectedOptimisticWindowExhausted |   (single cell, no fragmentation,
  |     RejectedVersionNotAccepted | RejectedSignatureInvalid |  informational only)
  |     | RejectedDuplicateNullifier                          |
  |                                                            |
  | on_ack_received(): informational only, reopens tracker    |
  |   for next increment regardless of accept/reject status   |
```

## Traffic Lifecycle

Payment traffic, distinct from application data — rides the same authenticated per-hop-0 V3 session a `DATA` cell would use (never the weaker unauthenticated link-local path), but is dispatched and processed separately from application forwarding.

## Cryptography

Dual ML-DSA-65 + Ed25519 signatures (`GuardBoundIncrement.client_sig`/`.guard_sig`), verified via `verify_bilateral()` (both must pass). Per-Guard credential derivation: `ml_dsa65_seed = HKDF-Expand(root_secret, "zero-bprime-cred-mldsa65-v1" ‖ guard_fingerprint, 32)`, `ed25519_seed = HKDF-Expand(root_secret, "zero-bprime-cred-ed25519-v1" ‖ guard_fingerprint, 32)`. Nullifier = BLAKE2b-256 of the same binding message the signatures cover, providing the double-spend/replay check (see `24-bprime-accounting-and-redemption.md`).

## Security Properties

- **Per-Guard credential unlinkability** — the load-bearing L3 privacy property described above.
- **Bilateral authentication** — a CLOSE is only accepted if both the client's signature over the binding message *and* the Guard's own locally-generated signature are consistent; the Guard never accepts a client-claimed guard signature.
- **CLOSE never forwarded**: a structural invariant enforced by `hop_index == 0` checking, tested (`test_bprime_23_close_dispatch_never_forwards`).
- **No logging on the packet-handling hot path**: `bprime_handle_increment_close` and the whole `bprime_bridge.rs` module are explicitly required to never log (`eprintln!`/`println!`/`log::`/`tracing::`), enforced by dedicated source-scanning tests (`test_bprime_24_close_dispatch_never_logs`, `test_21_module_source_has_no_print_macros`) — this reflects CLAUDE.md's hot-path no-observable-response rule.

## Failure Behavior

Every rejection status (`RejectedOptimisticWindowExhausted`, `RejectedVersionNotAccepted`, `RejectedSignatureInvalid`, `RejectedDuplicateNullifier`) is returned as an explicit, typed ACK status — never a silent drop for a *structurally complete* CLOSE. An incomplete or malformed-so-far fragment set, by contrast, produces **no** ACK at all (fail-closed silence, per spec) rather than an error status, since there's nothing complete enough to evaluate yet.

## Performance / Cost Considerations

Increment thresholds (P2, byte cap and time cap) are `DEV_TEST_ONLY` values, not tuned production numbers; no real-world bandwidth/latency cost figures are present in the repository.

## Configuration

`BPrimeConfig::enabled` (default `false`), `ZERO_BPRIME_DEV_TEST` env var (the only way a live, non-test daemon process can enable the prototype, and only when compiled with `--features payments_bprime`), `optimistic_window_k`, `rebuild_cap_r`, `n_grace_epochs` — all explicitly marked DEV_TEST_ONLY in `config.rs`.

## Production Status

**DEV/TEST prototype, explicitly non-revenue-bearing.** See `PAYMENTS.md`/`BPRIME_PAYMENTS.md` for the full production-safety framing including `PRODUCTION_SETTLEMENT_ENABLED = false`.

## Tests and Validation

- `bprime_bridge/tests.rs`: `test_bprime_10_first_use_close_carries_credential`, `test_bprime_12_retry_resends_identical_cells_no_resign`, `test_bprime_22_l3_cross_guard_unlinkability`, `test_bprime_23_close_dispatch_never_forwards`, `test_bprime_24_close_dispatch_never_logs`.
- Live-wire integration tests (real UDP sockets, real production dispatch functions, not mocks) in `src/node_loop.rs`'s `bprime_wire_tests` module: 12 fail-closed negative tests (disabled Guard, unknown circuit, non-Guard hop, bad MAC, malformed payload, incomplete fragments, missing/tampered/mismatched credentials, duplicate nullifier, window exhaustion, malformed fragment header) and 5 replay/retry/restart tests (transport replay, ACK-loss retry, Guard restart, circuit rebuild, post-restart recovery) — added and verified in this same repository's recent history, run stably over 6 consecutive full test-suite executions with zero flakiness.

## Source Code

`src/bprime_bridge.rs` (`ClientBridge`, `GuardBridge`), `src/bprime_bridge/tests.rs`, `src/node_loop.rs` (`bprime_handle_increment_close`, `bprime_wire_tests`), `src/wire_cell.rs` (`BPRIME_INCREMENT_CLOSE`/`ACK` encode/decode), `src/payments_bprime/guard_binding.rs` (`GuardBoundIncrement`, `verify_bilateral`), `src/payments_bprime/identity.rs` (`DualKeyPair`, credential derivation).

## Related ADRs / Documentation

`document/decisions/0027-bprime-increment-closure-wire-messages.md` (normative for this feature), `docs/migration/PAYMENTS_FINAL_ADR.md`, `docs/migration/PAYMENTS_IMPLEMENTATION_DECISION_MATRIX.md`.

## Known Limitations / Gaps

- All numeric thresholds are `DEV_TEST_ONLY` placeholders (P4's `optimistic_window_k`, P10's `rebuild_cap_r`, P2's byte/time caps) — none are F-7/S3-approved production values.
- `CAP_BPRIME` capability-bit negotiation (ADR 0027 §12) is authorized by the ADR but not mandated for v1 — a Guard that doesn't support B′ simply silently discards the unrecognized packet type, which is correct fail-safe behavior but means a client currently has no advance signal of Guard support before attempting a CLOSE.
