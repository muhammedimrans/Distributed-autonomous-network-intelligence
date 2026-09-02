# Operational Monitoring and Metrics

## What It Is

Prometheus-style text-exposition metrics servers (`src/node_monitor.rs`, `src/metrics.rs`), a forbidden-telemetry-boundary enforcement module (`src/obs.rs`), and a continuous-operation health assessment tool (`src/operational_monitor.rs`, "R18 public alpha operations").

## Why Zero Protocol Uses It

Operators need visibility into whether their node is healthy without that visibility becoming a privacy leak — this feature exists specifically to give the former without the latter.

## Why It Matters for Privacy

`obs.rs` is the structural enforcement point for CLAUDE.md's forbidden-telemetry list: every counter function it exposes takes **no arguments** — no peer address, no circuit ID, no packet-derived value can be passed in, by construction. This isn't a policy that relies on developer discipline at every call site; a call site literally cannot pass a forbidden field to an `obs.rs` function because the function signature doesn't accept one.

## Advantages

- Aggregate-only counters (handshakes succeeded, cells forwarded, discards by reason) give useful operational signal without per-entity granularity that could correlate to a specific client or circuit.
- Two separate metrics servers (`node_monitor.rs` at 9090, `metrics.rs` at 9091) with distinct scopes rather than one endpoint conflating relay-health and node-lifecycle metrics.

## Where It Is Used

Any node role that wants operational visibility; `operational_monitor.rs`'s "R18" assessment is aimed at validating the network under real, continuous multi-node traffic.

## When It Is Used

Continuously, whenever the metrics/monitor server is running (`zero monitor [--port]`, `zero metrics serve [--port]`).

## Protocol Flow

```
Relay packet loop (node_loop.rs)
        |
        v
obs::event_*() calls -- NO ARGUMENTS accepted for any peer/circuit/packet-derived value
        |
        v
in-memory aggregate counters
        |
        v
node_monitor.rs: GET /metrics (Prometheus text), GET /health  (port 9090)
metrics.rs:      GET /health, /metrics, /stats, /version       (port 9091)
```

## Traffic Lifecycle

Not application traffic — an out-of-band observability layer over the relay's own internal event counters.

## Cryptography

None.

## Security Properties

**Structural forbidden-telemetry enforcement** — the `obs.rs` API surface makes it a compile error (not a runtime check) to pass a forbidden field into an event counter, since the functions simply don't accept arguments.

## Failure Behavior

Not security-relevant; a metrics server being unreachable doesn't affect the relay's core packet-forwarding behavior.

## Performance / Cost Considerations

No numerical data present.

## Configuration

`DEFAULT_MONITOR_PORT = 9090`, `DEFAULT_METRICS_PORT = 9091`.

## Production Status

**Production implemented.**

## Tests and Validation

No specific test function names were enumerated in this research pass; `obs.rs`'s argument-free function-signature design is itself directly verifiable by reading the module (every `event_*` function takes `()`).

## Source Code

`src/node_monitor.rs`, `src/metrics.rs`, `src/obs.rs`, `src/operational_monitor.rs`.

## Related ADRs / Documentation

CLAUDE.md — "Forbidden in logs, metrics, and telemetry" section (this feature is the code-level enforcement of that policy).

## Known Limitations / Gaps

None found specific to this feature.
