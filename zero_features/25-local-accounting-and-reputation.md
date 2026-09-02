# Local Accounting and Reputation (Non-B′)

## What It Is

Two independent, purely-local tracking systems, entirely separate from the B′ payment prototype: `src/accounting.rs` (bandwidth/contribution-unit tracking, no settlement) and `src/reputation.rs` (per-node trust scores that feed path selection). Neither system moves money, tokens, or any real-world value.

## Why Zero Protocol Uses It

Operators and users benefit from visibility into how much a node has contributed/used (`accounting.rs`) and the network benefits from a client remembering which relays have historically behaved well vs. poorly (`reputation.rs`) so path selection can weight toward reliable relays — without either mechanism requiring a blockchain, token, or staking system.

## Why It Matters for Privacy

`accounting.rs` explicitly excludes Guard-hop bytes from relay earnings calculations specifically "to avoid rewarding an entry node that knows client IP" — i.e., the accounting design itself was shaped by a privacy consideration (not rewarding the one role with the most sensitive visibility disproportionately). `reputation.rs` is purely local and per-node — it is never transmitted to, or read from, a directory/consensus/DirAuth system, so it cannot become a cross-client correlation channel.

## Advantages

- No blockchain, no token, no staking — `accounting.rs`'s header states this directly; the system is deliberately simpler than the alternative it could have been.
- Reputation decay toward a neutral target (`DECAY_TARGET = 50.0`, `DECAY_RATE = 0.02` per call) means a node's score naturally recovers over time rather than a one-time bad event being permanent (except for the specific `SCORE_BLACKLIST` threshold, which does auto-recover once the score climbs sufficiently above it).
- Sybil-resistant identity binding: reputation is keyed by hex-encoded Ed25519 pubkey (not just IP:port, which a Sybil attacker could rotate through cheaply), with a legacy IP:port key format retained only for migration.

## Where It Is Used

`accounting.rs`: any node tracking its own usage/earnings, surfaced via `zero accounting status/usage/earnings/top/export`. `reputation.rs`: Client (feeds path-selection weighting) and relay (self-tracking, surfaced via `zero reputation status/top/reset`).

## When It Is Used

Continuously, updated on every relevant event (circuit built/failed, handshake success, reply success/timeout, etc.); reputation decay runs periodically.

## Traffic Lifecycle

Neither system is itself traffic — both are local bookkeeping *about* traffic (bytes moved, circuits built, latency observed), never part of the wire protocol.

## Cryptography

Reputation keying uses the node's existing Ed25519 identity key (hex-encoded), not a new cryptographic mechanism.

## Security Properties / Weighting Model

- `reputation.rs` score deltas: handshake OK +2.0, circuit OK +1.0, circuit fail −10.0, reply OK +1.0, timeout −5.0, plus latency-based ±1.0/−2.0 adjustments below/above 50ms/300ms thresholds.
- `SCORE_INITIAL = 25.0`, `SCORE_MAX = 100.0`, `SCORE_MIN = 0.0`, `SCORE_BLACKLIST = 10.0` — a node scoring below the blacklist threshold has `weight() == 0` (excluded from `rep_weight`-based selection) until it recovers above `SCORE_BLACKLIST + 5.0`.
- `accounting.rs`'s `ContributionScore`: weighted 0.35 reputation / 0.30 uptime / 0.25 bandwidth / 0.10 service.
- Reputation directly feeds `path_selection.rs`'s `SublinearWeightCalculator` (`weight(r) = 100 × rep_factor × bw_factor × stake_factor`) and `guard.rs`'s rotation logic (`RotationTrigger::LowReputation` fires below `GUARD_REPUTATION_FLOOR = 25.0`).

## Failure Behavior

A blacklisted node is excluded from weighted selection entirely (`weight() == 0`), not merely down-weighted — a hard exclusion, not a soft preference.

## Performance / Cost Considerations

No numerical data present beyond the score constants themselves.

## Configuration

Persisted to `~/.zero_protocol/reputation.db` (with one-time migration from a legacy `~/.zero/reputation.json`) and `~/.zero_protocol/accounting.db`. No settlement/payment configuration exists for either.

## Production Status

**Production implemented**, and explicitly **not** a payment/settlement mechanism — `accounting.rs`'s own header states "No blockchain, no token, no staking," and `pending_units` in `NodeEarnings` is documented as "reserved for future settlement," not implemented today.

## Tests and Validation

No specific test function names for `accounting.rs`/`reputation.rs` were enumerated in this research pass; a reader should check those files' own test modules directly for current coverage.

## Source Code

`src/accounting.rs`, `src/reputation.rs`, `src/path_selection.rs` (`SublinearWeightCalculator`, reputation consumption), `src/guard.rs` (`RotationTrigger::LowReputation`).

## Related ADRs / Documentation

`document/decisions/0017-phase-9-economics-and-accounting.md` §4 "Status Update — Retirement as Implementation" — this is the authoritative source confirming `accounting.rs` is "active production bandwidth/contribution-unit tracking, unrelated to this ADR's economic/reward model or to the B′ ledger," while the older `src/economics.rs` and `src/proof_of_relay.rs` files (a 50/50 revenue-split + role-multiplier scheme, and a bilateral-receipt scheme respectively) are retired as implementations — see `24-bprime-accounting-and-redemption.md`'s "Known Limitations" for a documented discrepancy between this ADR and an older migration-catalog document on this exact point.

## Known Limitations / Gaps

- `NodeEarnings.pending_units` is documented as "reserved for future settlement" but no settlement mechanism exists — this is an honest placeholder, not a hidden capability.
- See `24-bprime-accounting-and-redemption.md` for the `SRC_DEAD_CODE_AND_REMOVAL_CATALOG.md` vs. `ADR 0017` discrepancy regarding whether `accounting.rs` should be considered active or superseded — ADR 0017's more recent status update is authoritative and states it is active.
