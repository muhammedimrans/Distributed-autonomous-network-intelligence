# B′ Accounting, Retention, and Redemption (P4–P10)

## What It Is

The accounting-side half of the B′ prototype: bounded optimistic acceptance (P4/P10), retention/version lifecycle for accepted increments (P8/P9), and the crash-safe redemption/treasury protocol that turns accepted increments into role-share-partitioned credit (P5-P7). See `23-bprime-payments-protocol.md` for the wire-level CLOSE/ACK exchange this accounting logic sits behind.

## Why Zero Protocol Uses It

A Guard accepting a client's payment increment without a synchronous round trip to a treasury (which would be far too slow for the packet-forwarding hot path) needs some bounded notion of "credit I'll extend before I've confirmed it" — otherwise either every increment blocks traffic, or a Guard has no limit on how much unconfirmed credit it's exposed to from one client. Separately, once increments are accepted, turning them into an actual payout needs to survive a crash at any point without double-paying or losing record of what happened.

## Why It Matters for Privacy

The retention layer is subject to the same forbidden-telemetry constraints as the rest of the codebase: `IncrementTracker`'s byte counter is explicitly never logged or exported to metrics, and the whole module tree has a dedicated test (`test_no_logging_macros_in_module_tree`) confirming no logging macro exists anywhere in it — a payment-accounting system is exactly the kind of subsystem that could otherwise become a per-circuit-byte-count leak (a CLAUDE.md-forbidden telemetry category) if it weren't held to this standard.

## Advantages

- The bounded formula `MAX_LOSS = (C + R) × K × P` (where `C` comes from the privacy level's own `circuit_count()`, never independently chosen) gives an explicit, provable upper bound on how much unconfirmed credit a Guard is ever exposed to from one client, rather than an informal "trust the client a little" policy.
- Crash-safe redemption uses a durable intent record written *before* any state mutation, so recovery can always determine exactly how far a redemption got and resume correctly — including the specific case where a crash happens between the treasury commit and the Guard-side cleanup (the recovery function distinguishes `Aborted` from `CompletedGuardCleanup` based on whether the treasury-side payout was actually already recorded).
- Worst-case raw-material retention is bounded at 2×n_grace epochs, not indefinite — a Guard's pending-increment store cannot grow forever even under sustained non-redemption.

## Where It Is Used

Client (`ConcurrencyState`, P4/P10), Guard (`GuardPendingIncrementStore`, P8; `VersionPolicy`, P9; redemption/treasury logic, P5-P7).

## When It Is Used

Continuously during an active B′-enabled session (P4/P10 concurrency tracking); periodically at epoch boundaries (P7 redemption batching, P8 sweep).

## Protocol Flow (Crash-safe redemption, P7)

```
durable_redeem_batch():
        |
        v
1. Write RedemptionIntent{guard, epoch_id} DURABLY FIRST
        |
        v
2. In-memory pipeline::redeem_batch mutation
   (batches + redeems, applies P5's RoleShares partition,
    credits GuardBalanceLedger + InteriorPoolLedger)
        |
        v
3. Treasury durable write   <-- THE COMMIT POINT
        |
        v
4. Guard-side durable write  (pure cleanup, not a second commit)
        |
        v
5. Delete the intent record
```

Recovery (`recover_redemption_intent`, resolving a crash at any of the 5 steps above): checks `PayoutIdempotency::is_recorded` for `(guard, epoch_id)` — if **not** recorded, the crash happened before step 3 (`Aborted`: intent deleted, nothing real happened, safe to retry from scratch); if recorded, the crash happened at/after step 3 (`CompletedGuardCleanup`: re-runs only the Guard-side cleanup, without re-crediting the treasury).

## Traffic Lifecycle

Payment/accounting traffic, entirely off the packet-forwarding path — P4/P10 concurrency tracking is local, connect-path-free (no synchronous network round trip per increment); redemption is a periodic batch process, not tied to any specific circuit's traffic.

## Cryptography

Reuses B′'s bilateral-signature/nullifier mechanisms from `23-bprime-payments-protocol.md` — no new cryptography introduced at this layer. `FileDurableStore`'s persistence uses atomic write-then-rename (temp file → fsync → rename), not a cryptographic mechanism, but a crash-consistency one.

## Security Properties

- **Bounded loss exposure** (`MAX_LOSS` formula above), continuously enforced, not just a documented target.
- **Idempotent redemption**: a repeated `run_epoch_tick` call for an already-redeemed epoch is a safe no-op (`PayoutIdempotency`).
- **Duplicate-nullifier rejection at two layers**: authoritatively at the treasury (`SpentIncrementRegistry::try_spend`), and secondarily at the Guard's own pending store — belt-and-suspenders, not reliance on a single check.
- **Version-gated acceptance/redemption** (P9): `VersionPolicy` allows new-increment acceptance only under the active version, but allows redemption under either the active or a bounded grace-window version — letting a version migration complete without stranding already-accepted-but-not-yet-redeemed increments.

## Failure Behavior

Every documented crash point (before intent write, after intent before treasury, after treasury before Guard cleanup, during retry, duplicate batch submission) has a corresponding tested recovery path — see Tests below. No crash point in this protocol is undocumented or untested.

## Performance / Cost Considerations

`n_grace_epochs` (shared by both P8's sweep and P9's grace-window expiry) defaults to 2 in the DEV_TEST_ONLY config — not a tuned production value. No numerical throughput/latency figures beyond this are present in the repository.

## Configuration

`optimistic_window_k`, `rebuild_cap_r`, `n_grace_epochs`, `RoleShares` (P5, currently a DEV_TEST_ONLY 50/50 entry/interior placeholder, explicitly stated as "not F-4-adjacent production values") — all in `BPrimeConfig`, all DEV_TEST_ONLY.

## Production Status

**DEV/TEST prototype.** `RoleShares::DEV_TEST_ONLY` is explicitly called out in its own doc comment as "not a real distribution mechanism yet" — F-4/P5's actual production values remain an open decision per `docs/migration/PAYMENTS_IMPLEMENTATION_DECISION_MATRIX.md`.

## Tests and Validation

- `test_composed_15_max_loss_never_exceeded_end_to_end` — the P4/P10 bound holds under composed real usage, not just in isolation.
- `test_missing_probe_fails_closed`, `test_conflicting_receipt_fails_closed` (P6 interior quality gating).
- `test_p9_11_v1_accepted_for_redemption_during_grace`, `test_p9_12_v1_rejected_after_grace_expires`, `test_p9_14_rollback_v3_does_not_reactivate_v1_tag` (P9 version-grace correctness, including the specific anti-downgrade check that a rollback can't reactivate a previously-superseded version tag).
- `test_redeem_crash_2_after_intent_before_treasury`, `test_redeem_crash_3_6_7_after_treasury_before_guard_cleanup`, `test_redeem_write_order_regression_guard`, `test_file_backed_redemption_intent_crash_duplicate_and_payout_idempotency` — the crash-recovery matrix.
- `test_distinct_nonces_never_collide_on_nullifier`, `test_cross_guard_redemption_impossible`, `test_double_spend_detected`, `test_accounting_16_no_duplicate_accounting_or_payout` — replay/double-spend prevention.
- `test_no_logging_macros_in_module_tree` — confirms no logging exists anywhere in this module tree.

## Source Code

`src/payments_bprime/concurrency.rs` (P4/P10), `retention.rs` (P8), `version.rs` (P9), `redemption.rs`/`treasury.rs`/`quality.rs` (P5-P7), `recovery.rs` (crash-safe orchestration), `persistence.rs` (`FileDurableStore`), `accounting.rs` (`Nullifier`, `SpentIncrementRegistry`).

## Related ADRs / Documentation

`docs/migration/PAYMENTS_FINAL_ADR.md`, `docs/migration/PAYMENTS_IMPLEMENTATION_DECISION_MATRIX.md` (canonical P1-P10 definitions).

## Known Limitations / Gaps

- Every numeric threshold and `RoleShares` split is a DEV_TEST_ONLY placeholder — none reflect a decided production economic model.
- `document/migration/SRC_DEAD_CODE_AND_REMOVAL_CATALOG.md` recommends deleting `src/accounting.rs` (the separate *local, non-B′* accounting module — see `25-local-accounting-and-reputation.md`) as superseded, while ADR 0017's later status update calls that same file "active production" and retires *different* files (`economics.rs`, `proof_of_relay.rs`) instead — a genuine, unresolved discrepancy between two in-repo documents. The ADR 0017 status update (dated 2026-08-27) is more recent and should be treated as authoritative; the catalog's recommendation on this specific point is stale. See `DOCUMENTATION_AUDIT.md`.
