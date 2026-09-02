# Replay Protection

## What It Is

Three distinct anti-replay data structures used at different points in the protocol: `ReplayWindow` (legacy, classical path), `SlidingReplayWindow` (V3 per-circuit forward/backward sequence tracking), and `BoundedSequenceReplaySet` (V3 EXTENDED-reply dedup), all in `src/replay.rs`.

## Why Zero Protocol Uses It

Onion-encrypted cells are, by design, not individually identifiable as "new" vs. "already processed" without an explicit mechanism — an attacker who captures a valid cell can resend it. Without replay protection, a captured cell could be replayed to trigger duplicate processing (duplicate application data delivery, duplicate B′ payment credit, or a timing-analysis primitive built from forcing repeated relay work).

## Why It Matters for Privacy and Security

Replay isn't just a data-integrity concern here — a successfully replayed cell that produces an observable side effect (a different response, a delay, a resource consumption pattern) is itself a signal an adversary could use to probe circuit state or degrade a target's traffic. CLAUDE.md's "Never reuse a `(key, nonce)` or `(key, tweak)` pair" and "Never reuse a Circuit ID on a link" invariants are what replay protection exists to make actually true in practice, not just declared in policy.

## Advantages

- Three purpose-built structures instead of one generic one: `SlidingReplayWindow`'s anchored bitmap is efficient for the common case (monotonically-increasing sequences from one origin), while `BoundedSequenceReplaySet`'s anchor-free design correctly handles EXTENDED replies, which can legitimately arrive from multiple independent, far-apart randomized sequence origins on one link — an anchored window would wrongly reject a second origin's first value.
- Structural ordering: header-MAC verification always happens *before* the replay window is consulted (proven by test), so an attacker without the right key can't use replay-window state as an oracle.

## Where It Is Used

Every relay hop, per circuit: `V3RelaySession.replay` (upstream/forward), `.bwd_replay` (Data-cell backward, one coherent Exit-originated sequence space), `.extended_bwd_replay` (EXTENDED replies specifically, capacity 64).

## When It Is Used

Per cell, continuously, for the lifetime of a circuit — checked as part of the same validation pipeline every incoming cell goes through.

## Protocol Flow

```
Incoming cell
     |
     v
verify_header_mac()  <-- ALWAYS FIRST, structurally
     |
    ok
     |
     v
replay window check_and_insert(sequence)
     |
   +-+-------------------+
   |                     |
  accept              reject (duplicate/stale)
   |                     |
   v                     v
process cell        discard, DiscardReason::Replay,
                     no response
```

## Traffic Lifecycle

Applies to every cell type that carries a per-hop sequence number — forward data cells, backward data cells, and EXTENDED replies each have their own independent replay window, so a duplicate in one traffic category can't be confused with (or evict state from) another.

## Cryptography / Mechanism

- **`ReplayWindow`** (legacy): `HashSet<[u8;24]> + VecDeque<[u8;24]>`, fixed-size sliding cap of 65,536 entries, FIFO eviction of the oldest nonce on overflow.
- **`SlidingReplayWindow`** (V3, per spec/wire.md §9.5): bitmap-based over `sequence: u64`. Tracks the highest accepted sequence `H` and an 8192-bit ring bitmap. A sequence greater than `H` is accepted and advances `H` (clearing newly-exposed bitmap slots); a sequence within the window behind `H` and not-yet-seen is accepted; anything else is rejected.
- **`BoundedSequenceReplaySet`**: `HashSet<u64> + VecDeque<u64>`, no anchor — remembers the last N raw values (capacity 64 for EXTENDED replies) and rejects only exact repeats, correctly handling multiple independent sequence origins on one link.

## Security Properties

- **Replay resistance** at the transport/cell level, independent of and complementary to any application-layer (B′) nullifier-based replay protection (see `23-bprime-payments-protocol.md`).
- **Circuit-ID uniqueness** (CLAUDE.md invariant) is enforced structurally by the circuit table lookup that routes an incoming cell to its `V3RelaySession` in the first place — a reused `cid` on a link would collide with an existing table entry.
- **Nonce/tweak uniqueness** is enforced by the combination of the tweak construction (`direction ‖ hop_index ‖ epoch ‖ sequence`, see `07-onion-routing-and-layered-encryption.md`) and these replay windows rejecting a repeated `sequence` for a given key.

## Failure Behavior

Fail-closed: a rejected (replayed/stale) cell is silently discarded (`DiscardReason::Replay`), no response, no distinguishable behavior difference from any other discard reason visible to an observer.

## Performance / Cost Considerations

`SlidingReplayWindow`'s bitmap is a fixed 1024-byte (8192-bit) allocation per circuit per direction — bounded, not proportional to traffic volume. No numerical throughput/latency data is present in the repository.

## Configuration

None — window sizes (65,536 for the legacy window, 8192 bits for the sliding window, 64 entries for the bounded set) are compile-time constants, not runtime-configurable.

## Production Status

**Production implemented.**

## Tests and Validation

- `replay.rs:336` `duplicate_nonce_rejected`, `:356` `window_evicts_oldest_when_full` (legacy `ReplayWindow`).
- `replay.rs:413` `sliding_reject_exact_duplicate`, `:473` `sliding_large_jump_wipes_stale_slots` (`SlidingReplayWindow`).
- `replay.rs:570` `bounded_seq_no_anchor_distant_values_both_accepted`, `:593` `bounded_seq_capacity_evicts_oldest` (`BoundedSequenceReplaySet`) — the first of these specifically proves the anchor-free design correctly accepts two far-apart independent sequence origins, which an anchored window would wrongly reject.
- `wire_cell.rs:1345` `validate_rejects_replay`, `:1361` `validate_lookup_precedes_mac_structurally` — confirms MAC-before-replay-check ordering.

## Source Code

`src/replay.rs` (all three structures), `src/circuit.rs` (`V3RelaySession`'s three window fields), `src/wire_cell.rs` (`validate_cell` pipeline ordering).

## Related ADRs / Documentation

`spec/wire.md` §9.5 (sliding window algorithm), CLAUDE.md's cryptographic invariants #2-3.

## Known Limitations / Gaps

None found specific to this feature in the reviewed source; the design explicitly addresses a known limitation of naive anchored replay windows (multiple independent sequence origins) via the separate `BoundedSequenceReplaySet` structure.
