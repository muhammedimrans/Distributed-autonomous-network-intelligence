# B′ Payments — Complete Reference

B′ (PAY-001 Rev 2) is Zero Protocol's Guard-bound micropayment prototype. This document is the consolidated reference across its ten design components (P1-P10); `23-bprime-payments-protocol.md` covers the wire protocol in depth, `24-bprime-accounting-and-redemption.md` covers accounting/redemption in depth — read those for full detail on any one component.

**Read `PAYMENTS.md` first** for how B′ relates to the other two payment-adjacent systems in this repository (local accounting, and the retired `economics.rs`/`proof_of_relay.rs`) and for the production-safety gate summary. This document assumes that context.

## The Ten Components (canonical definitions, per `docs/migration/PAYMENTS_IMPLEMENTATION_DECISION_MATRIX.md`)

| # | Name | Implementing type/file |
|---|---|---|
| P1 | Increment denomination (single, fixed, network-wide unit) | `Denomination`, `payments_bprime/denomination.rs` |
| P2 | Increment size/interval (hybrid time-or-byte close trigger) | `IncrementTracker`/`IncrementThresholds`, `payments_bprime/increment.rs` |
| P3 | Lock/transfer construction and key binding (Guard-bound, non-transferable, bilateral dual-sign) | `GuardBoundIncrement`, `payments_bprime/guard_binding.rs` |
| P4 | Optimistic acceptance limit (bounded optimistic credit before treasury reconciliation) | `ConcurrencyState::try_accept_increment`, `payments_bprime/concurrency.rs` |
| P5 | Treasury role shares `ρ` (partitions, never scales) | `RoleShares`/`partition`, `payments_bprime/treasury.rs` |
| P6 | Interior quality-gating function (conjunctive probe × bilateral-receipt scoring) | `compute_epoch_weights`, `payments_bprime/quality.rs` |
| P7 | Redemption batching/cadence/timing decorrelation | `EpochConfig`/`jittered_delay`, `payments_bprime/redemption.rs` |
| P8 | Guard-side retention limit (PENDING→BATCHED→REDEEMED/QUARANTINED) | `GuardPendingIncrementStore`, `payments_bprime/retention.rs` |
| P9 | Increment version migration (versioned domain separation) | `VersionPolicy`, `payments_bprime/version.rs` |
| P10 | Concurrency semantics (multi-Guard spend; rebuild cap) | jointly with P4, `payments_bprime/concurrency.rs` |

All ten remain marked `OPEN` (numeric production values undecided) in the decision matrix; every numeric constant currently in the Rust tree is `DEV_TEST_ONLY`.

## Why This Design Shape

Running relay infrastructure has real costs; B′ explores how a client might compensate its Guard incrementally, without a synchronous payment round trip blocking the packet-forwarding hot path (P4's bounded optimism), without letting the payment mechanism itself become a cross-Guard correlation channel (P3's per-Guard credential derivation), and without an unreconciled increment ever growing an unbounded liability for the Guard (P8's bounded retention, P4's `MAX_LOSS` formula).

## The Credential Model (P3)

`ClientCredentialId`/`GuardId` both wrap a `DualPublicKey` (ML-DSA-65 + Ed25519 combined). A client's credential for a given Guard is **deterministically derived**, never randomly generated per-session: `ml_dsa65_seed = HKDF-Expand(root_secret, "zero-bprime-cred-mldsa65-v1"‖guard_fingerprint, 32)` (and the Ed25519 equivalent). Same root + same Guard ⇒ identical credential every time (stable within one Guard relationship, which is what lets a Guard-scoped running balance exist at all); same root + *different* Guard ⇒ cryptographically unrelated credentials (what prevents cross-Guard correlation). This is a deliberate, accepted tradeoff, not an oversight — see ADR 0027 §4.

## The Wire Exchange (P2/P3, in brief — full detail in `23-bprime-payments-protocol.md`)

`BPRIME_INCREMENT_CLOSE` (0x10, client→Guard) self-announces the credential on first use, carries a bilaterally-verifiable signed increment proposal. `BPRIME_INCREMENT_ACK` (0x11, Guard→client) is single-cell, informational-only — never treated as authorization; the Guard's own pending-increment store is the only durable acceptance record.

## The Accounting Chain (P4-P10, in brief — full detail in `24-bprime-accounting-and-redemption.md`)

Accept (bounded by P4's optimistic window, P10's rebuild cap) → retain (P8's PENDING→BATCHED→REDEEMED/QUARANTINED lifecycle, bounded at 2×n_grace epochs worst case) → version-gate (P9, active + bounded grace window) → redeem (P7's epoch-aligned batching with jittered timing decorrelation, P5's role-share partition, P6's interior quality-gating) — with every step of redemption crash-safe via a durable intent record written before any state mutation.

## Privacy Design

The per-Guard credential derivation (P3) is the load-bearing privacy property: at privacy level L3 (`15-privacy-levels-and-traffic-shaping.md`), a client has 3 simultaneous circuits, potentially through 3 different Guards. If B′ used one session-wide credential, those 3 Guards could collude and correlate "the same paying client is active on all of us right now" purely from comparing credential pubkeys. The per-Guard derivation makes the 3 credentials cryptographically unrelated, closing that channel. This property is directly tested (`test_bprime_22_l3_cross_guard_unlinkability`).

Additionally: no client IP, destination, circuit ID, or session ID is ever carried in a B′ message (ACK content is limited to `nonce`/`epoch_id`/`status` — nothing that could serve as an out-of-band correlation channel, per ADR 0027 §16), and the entire module tree is source-scanned by tests to confirm no logging macro exists anywhere in it.

## Verified Live-Wire (not just unit-tested)

Beyond the ~170 unit tests in `payments_bprime/tests.rs`, this repository's own recent development history includes real live-wire verification: a 7-process testnet (admin-da, trust-anchor, guard, mix1, mix2, exit, client) exercising real UDP sockets and a real 3-hop V3 circuit, with the client's P2 threshold repeatedly firing real CLOSE messages the Guard process received, decoded, and ACKed over the wire — 100+ consecutive round trips with correct nonce matching. Additionally, 17 dedicated live-wire tests (12 fail-closed negative cases, 5 replay/retry/restart cases) drive real `UdpSocket` pairs against the actual, unmodified production dispatch function (`bprime_handle_increment_close`), run stably over 6 consecutive full executions with zero flakiness.

## Production Status

**DEV/TEST prototype, explicitly non-revenue-bearing.** See `PAYMENTS.md` for the full gate summary (`PRODUCTION_SETTLEMENT_ENABLED = false`, `payments_bprime` feature not default, `BPrimeConfig::enabled` defaults `false`). Do not describe any B′ numeric threshold, `RoleShares` split, or capability as a decided production value — every one is explicitly `DEV_TEST_ONLY` in its own doc comment.

## Related Documents

`23-bprime-payments-protocol.md`, `24-bprime-accounting-and-redemption.md`, `PAYMENTS.md`, `document/decisions/0027-bprime-increment-closure-wire-messages.md`, `docs/migration/PAYMENTS_FINAL_ADR.md`, `docs/migration/PAYMENTS_IMPLEMENTATION_DECISION_MATRIX.md`.
