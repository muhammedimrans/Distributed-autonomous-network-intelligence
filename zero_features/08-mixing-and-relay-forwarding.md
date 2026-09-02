# Mixing and Relay Forwarding

## What It Is

A real Poisson-batching mixnet queue that delays and reorders cells before forwarding them, rather than a simple pass-through relay. The delay-sampling and enqueue logic lives in `src/reply.rs::forward`; the queue drain/shuffle logic lives in `src/mix_local.rs::flush_mix_queue`.

## Why Zero Protocol Uses It

Even with per-hop encryption, an observer who can watch traffic timing at two points on a circuit (e.g., between the client and a Guard, and between an Exit and its destination) can potentially correlate flows purely by *when* packets arrive, without ever breaking the encryption. Mixing — delaying and reordering cells rather than forwarding them immediately — breaks the tight timing correlation an end-to-end timing-analysis attack depends on.

## Why It Matters for Privacy

Without mixing, cell N arriving at hop 1 at time T predictably produces cell N leaving hop 1 at time T+ε for a fixed small ε, letting a timing-correlation adversary link flows across hops even without decrypting anything. Poisson (exponential) delay sampling is specifically chosen for its **memoryless property**: knowing how long a cell has already waited gives an observer no information about how much longer it will wait, which is what makes this resistant to timing-correlation attacks (per the module's own doc comments).

## Advantages

- One shared mixing mechanism (`mix_queue`/`MixPolicy`) is used by both the classical Sphinx/RelayCell path and V3 relay-hop cell forwarding — "no second mixing system" (per code comment in `node_loop.rs`), reducing the chance of a mixing-policy inconsistency between code paths.
- Delay is drawn from a real Exponential distribution (inverse-CDF sampling), not a fixed or uniform delay, which would be trivially predictable/subtractable by an observer.

## Where It Is Used

Any relay hop that calls `reply::forward` — in practice this covers relay-hop cell forwarding generically (the mechanism is not Guard/Mix/Exit-specific; whichever hop role is relaying a cell uses the same queue).

## When It Is Used

Per relay-hop cell, continuously, whenever `policy.mixing_enabled` is true for the active `PrivacyLevel` (see `15-privacy-levels-and-traffic-shaping.md` — mixing is enabled only at L3).

## Protocol Flow

```
Incoming cell at a relay hop
        |
        v
policy.mixing_enabled? --no--> send immediately, no queuing
        |
       yes
        |
        v
delay ~ Exponential(lambda_ms), capped at 1.5x mean
release_at = now + delay
push QueueEntry{data, dest, release_at} onto mix_queue
        |
        v
mix_queue.len() >= batch_min? --no--> wait for more entries or next flush tick
        |
       yes
        v
flush_mix_queue(): drain all entries with release_at <= now,
                   SHUFFLE them (SliceRandom::shuffle),
                   send in shuffled order
```

## Traffic Lifecycle

Data-plane (and classical control-plane traffic that shares the same forwarding path). Runs between cell arrival and cell departure at every relaying hop, for the circuit's lifetime.

## Cryptography

None directly — mixing operates on already-encrypted cells; it is a traffic-timing defense, not a cryptographic one.

## Security Properties

- **Timing-correlation resistance** at hops where mixing is enabled (L3 privacy level), via memoryless exponential delay plus batch reordering.
- **No property claimed** at L1/L2, where `mixing_enabled()` is false and packets forward immediately with no queuing.

## Failure Behavior

- Over the V3-cell-specific queue cap (`V3_MIX_QUEUE_MAX = 4096`, `node_loop.rs:43`), cells are silently discarded (`obs::event_discard`) rather than causing unbounded memory growth.
- The classical-traffic path through `mix_local.rs`/`reply.rs` itself has **no built-in size cap** — it relies entirely on `batch_min`/periodic-flush cadence to bound memory, per an explicit code comment acknowledging this.

## Performance / Cost Considerations

Mixing adds latency by design — delay is capped at 1.5× the configured mean (`max_mix_delay()` is 50 ms at L3). No numerical throughput data beyond these configured bounds is present in the repository.

## Configuration

- `PrivacyLevel::mixing_enabled()` — true only for L3.
- `PrivacyLevel::lambda_ms()` — the exponential distribution's mean delay parameter; 0 for L1/L2, 1/20 (20ms mean) for L3.
- `V3_MIX_QUEUE_MAX = 4096` (`node_loop.rs:43`) — hard cap specifically for V3 relay-hop cells sharing this queue.

## Production Status

**Production implemented**, gated by privacy level (only active at L3 by default configuration).

## Tests and Validation

`mix_local.rs` and `circuit.rs` were confirmed (via direct grep) to contain **no `#[test]` functions** — the queue-flush/shuffle mechanism itself has no dedicated unit tests in these two files. Coverage of the surrounding delay-sampling and dispatch logic would need to be found in `reply.rs`/`node_loop.rs` test modules if present; none were identified as directly testing the shuffle/batch behavior of `flush_mix_queue` itself.

## Source Code

`src/mix_local.rs` (`QueueEntry`, `flush_mix_queue`), `src/reply.rs` (`forward`, `send_reply`, Poisson delay sampling), `src/node_loop.rs` (V3-cell queue cap and dispatch into the shared queue).

## Related ADRs / Documentation

`document/decisions/0014-phase-6-privacy-profiles-and-traffic-shaping.md` (defines which privacy levels enable mixing).

## Known Limitations / Gaps

- No explicit size bound on the classical-traffic mix queue beyond `batch_min`/flush-cadence behavior — only the V3-cell-specific path has a hard numeric cap.
- No dedicated unit test directly exercises `flush_mix_queue`'s shuffle/batch-release behavior in isolation.
