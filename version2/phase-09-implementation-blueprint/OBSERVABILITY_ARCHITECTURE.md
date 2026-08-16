# Observability Architecture

**Baseline:** Zero Protocol V1.0 (frozen) · **Date:** 2026-08-01
**Traces to:** `phase-06-operations/OBSERVABILITY_AND_DIAGNOSTICS_PLAN.md` · INV-ROUTE-02, INV-AUTH-05

---

## 1. The governing constraint

Observability wants to correlate events across hops. **The protocol exists to prevent exactly
that correlation.**

```mermaid
flowchart TB
    W["Debugging wants:<br/>trace one packet across all hops"]
    P["Protocol guarantees:<br/>no party can associate a packet's<br/>input with its output"]
    W -.direct conflict.-> P
    R["RULE O-1 — identifiers never cross a hop boundary.<br/>Correlation is available WITHIN a node and WITHIN<br/>the client, and nowhere else."]
    P --> R
    classDef rule fill:#e8eef7,stroke:#3b5b8c
    class R rule
```

A log line or trace span carrying an identifier across a hop reconstructs the
predecessor→successor association INV-ROUTE-02 forbids — in a **persistent, searchable,
seizable** form. It would be a linking oracle built by the operations team rather than an
adversary.

## 2. Identifier scopes

| Identifier | Scope | Logged | Persisted | Transmitted |
|---|---|---|---|---|
| Correlation ID | One operator action | Yes | Yes | — no traffic association |
| Session ID | **Client-local only** | Client diagnostics | No | No |
| Circuit ID | **Client-local only** | Client diagnostics | No | No |
| Packet ID | **In-process only** | `DEBUG` ring buffer | **Never** | Never |
| `op_id` | One node-local processing operation | `DEBUG` | No | Never |

**Why the client is different:** the client already knows its own circuit and destinations.
Telemetry cannot tell it anything it lacks. A node learning its own flow's shape is a node
that could report it.

## 3. Prohibited fields

```mermaid
flowchart LR
    subgraph FORBID["MUST NOT appear at any level"]
        F1["Circuit identifier"]
        F2["Two peer addresses in one record"]
        F3["Client address at any node"]
        F4["Destination beyond aggregate counters"]
        F5["Key material or anything derived"]
        F6["Payload content or length"]
        F7["Delay applied to a specific packet"]
    end
    D9["Finding D-09: node.rs:1814 emitted cid + from +<br/>stored_downstream + upstream in ONE record.<br/>Remediated in Wave 0. OBS-T01 guards recurrence."]
    FORBID -.-> D9
    classDef warn fill:#fdecea,stroke:#b3261e,font-size:11px
    class D9 warn
```

## 4. The `obs.rs` design

```mermaid
classDiagram
    class ObsCounters {
        +AtomicU64 backward_relay_replies
        +AtomicU64 discards_total
        +AtomicU64 discards_replay
        +AtomicU64 discards_epoch
        +AtomicU64 discards_auth
        +AtomicU64 discards_malformed
    }
    class DiscardReason {
        <<enumeration>>
        Replay
        Epoch
        Auth
        Malformed
    }
    class API {
        +event_backward_relay_reply()
        +event_discard(DiscardReason)
        +snapshot() ObsSnapshot
        +render_prometheus() String
    }
    API --> ObsCounters
    API --> DiscardReason
```

**The signatures enforce OBS-C1.** `event_backward_relay_reply()` takes **no arguments** — it
cannot record who the reply came from or where it went. `event_discard()` takes a **closed
enum**, so a caller cannot smuggle an identifier into a free-text reason.

This is structural compliance: a reviewer establishes it by reading the signature, not by
reasoning about every call site.

## 5. Metrics

| Metric | Type | Labels | Purpose |
|---|---|---|---|
| `packets_processed_total` | Counter | role, outcome | Throughput |
| `packets_discarded_total` | Counter | role, reason | Failure distribution |
| `replay_rejections_total` | Counter | role | Replay pressure |
| `epoch_rejections_total` | Counter | role | Clock health |
| `handshake_rejections_total` | Counter | stage | Pre-auth efficacy |
| `queue_depth` | Gauge | role | Congestion (aggregate) |
| **`replay_state_bytes`** | Gauge | role | **INV-TIME-02 conformance, observable in production** |
| `clock_offset_seconds` | Gauge | — | Time sync |
| `membership_version` | Gauge | — | Freshness |
| `exit_policy_rejections_total` | Counter | rule class | Operator protection |

**Prohibited labels:** peer address · circuit · destination · per-client bandwidth · per-peer
latency histograms.

**`replay_state_bytes` exists specifically so a conformance regression is visible in
production.** If it scales with session count, a confirmed defect has returned.

## 6. Tracing scope

```mermaid
flowchart TB
    OK1["Within one node, one operation (op_id)"] --> A1[PERMITTED — DEBUG, non-persisted]
    OK2["Within the client, across its own path"] --> A2[PERMITTED — client knows its path]
    OK3["Authority ↔ operator workflow"] --> A3[PERMITTED — no traffic association]
    NO["ACROSS NODES"] --> A4["PROHIBITED — this IS the linking oracle"]
    classDef bad fill:#fdecea,stroke:#b3261e
    class A4 bad
```

**Consequence, stated plainly:** it is not possible to trace a packet end-to-end through the
production network. Cross-hop diagnosis is done by correlating **aggregate** symptoms and by
reproducing in the local test network, where full tracing is available because no real user
traffic exists.

This makes some debugging harder. It is the intended trade.

## 7. Health endpoints

```mermaid
flowchart LR
    subgraph BIND["127.0.0.1 ONLY"]
        H["/health — liveness"]
        R["/ready — membership valid, epoch current, clock in tolerance"]
        M["/metrics — Prometheus exposition"]
    end
    EXT[External probe] -.-x BIND
    OOB[Operator management path] --> BIND

    W["A reachable /health identifies a Zero Protocol node<br/>in ONE request, defeating the anti-probing property<br/>the transport layer provides — INV-AUTH-05"]
    BIND -.-> W
    classDef warn fill:#fdecea,stroke:#b3261e,font-size:11px
    class W warn
```

**Current state: satisfied.** `metrics.rs:269` and `node_monitor.rs:323` bind to `127.0.0.1`.
This is correct and non-obvious — preserve it.

## 8. Alerting

| Alert | Condition | Severity | Response |
|---|---|---|---|
| Clock drift | Offset beyond epoch tolerance | **Critical** | Correct time sync |
| **Replay state growth** | `replay_state_bytes` scales with sessions | **Critical** | **Conformance regression — escalate to engineering** |
| Membership stale | Version unchanged past refresh | High | Verify authority reachability |
| Authority divergence | Below-threshold agreement | **Critical** | Fail-closed is automatic; investigate |
| Discard rate spike | Sustained rise | Medium | Determine reason class |
| Queue saturation | Sustained at capacity | Medium | **Do not alter delay or observable behaviour** |

**Alert payloads are log records** and are subject to the same field prohibitions.

## 9. Incident classes

```mermaid
flowchart TD
    D[Detect] --> T[Triage] --> C{Classify}
    C -->|Operational| O["Operator — capacity, config, environment"]
    C -->|Conformance| CF["ENGINEERING ESCALATION —<br/>an invariant no longer holds"]
    C -->|Security| S["Security reviewer + authority set"]
    CF --> N["Do NOT work around it. The workaround<br/>would be an architectural change made in production."]
    classDef warn fill:#fdecea,stroke:#b3261e,font-size:11px
    class N warn
```

## 10. Conformance tests

| ID | Test | Status |
|---|---|---|
| **OBS-T01** | Collect logs from all nodes; attempt to join any two records on any field | **PASS** — primary anchor |
| OBS-T02 | Enumerate metric labels | Absent |
| OBS-T03 | Probe endpoints from non-loopback | Absent — would likely pass |
| OBS-T04 | Compare traffic with telemetry on and off | Absent |
| OBS-T05 | Release build contains no `TRACE` | Absent |
| OBS-T06 | Search persisted logs for prohibited fields | Absent |
| OBS-T07 | `replay_state_bytes` vs session count | Absent — metric does not exist |

## 11. Outstanding

| Gap | Effort |
|---|---|
| Structured logging — 1,916 `println!`/`eprintln!`, no framework, no levels | 4 pts |
| `replay_state_bytes` gauge | 1 pt |
| Metric label allowlist audit | 1 pt |
| Dashboards, alerting, runbook | 4 pts |
| OBS-T02…T07 | 2 pts |

**Because no level system exists, diagnostic output cannot currently be disabled in
production.** The plan's requirement that `DEBUG` be off by default and never persisted cannot
be satisfied until a framework is adopted.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-08-01 | Blueprint | Initial observability architecture. |
