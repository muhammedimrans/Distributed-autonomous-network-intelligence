# Observability and Diagnostics Plan

**Document type:** Operational engineering
**Version:** 1.0 · **Date:** 2026-07-31
**Architecture baseline:** Zero Protocol **V1.0** (frozen — read-only)

---

## 1. The governing tension

Observability wants to correlate events across hops. **The protocol exists to prevent exactly that
correlation.**

INV-ROUTE-02 forbids a relay from retaining any state associating inbound traffic with outbound traffic.
A log line, a metric label, or a trace span that carries an identifier across a hop boundary
reconstructs that association — in a persisted, searchable, seizable form. It would be a linking oracle
built by the operations team.

This plan therefore adopts one rule from which everything else follows:

> **RULE O-1 — Identifiers never cross a hop boundary.**
> No identifier present in a log, metric, trace, or diagnostic on one node may correspond to an
> identifier on any other node. Correlation is available *within* a node and *within* the client, and
> nowhere else.

This is not a limitation imposed on operations by paranoia. It is the same property the protocol
provides, applied to the telemetry that describes the protocol.

### 1.1 Constraints

| # | Constraint | Source |
|---|---|---|
| **OBS-C1** | No cross-hop identifier correlation, in any signal | INV-ROUTE-02 |
| **OBS-C2** | Telemetry MUST NOT alter observable traffic behaviour | INV-COVER-01, INV-ROUTE-05 |
| **OBS-C3** | Health and metrics endpoints MUST NOT be reachable from the protocol port or the public internet | INV-AUTH-05 |
| **OBS-C4** | Persisted telemetry granularity is the minimum supporting operation | `ZP-M-63` |
| **OBS-C5** | Telemetry MUST NOT record client addresses, destinations, or their association | Threat Model A-LEGAL |
| **OBS-C6** | Emission of telemetry MUST NOT be triggered by protocol traffic events in a way that leaks timing | INV-COVER-01 |

---

## 2. Structured logging standard

**Format.** Structured key-value records, machine-parseable, one event per record.

**Mandatory fields**

| Field | Meaning | Constraint |
|---|---|---|
| `ts` | Event time | Node-local, monotonic where available |
| `level` | Severity | See §2.2 |
| `node_role` | guard / relay / mix / exit / authority | Static |
| `subsystem` | Owning EDS | Static |
| `event` | Event type from a closed vocabulary | No free text in the event field |
| `op_id` | **Node-local operation identifier** | **Ephemeral. Never leaves the node. Never derived from packet content** |

**Prohibited fields — MUST NOT appear at any level**

| Prohibited | Why |
|---|---|
| Circuit identifier | Crosses a hop boundary → linking oracle (OBS-C1) |
| Packet identifier derived from packet content | As above |
| Peer address in combination with any other peer address | Reconstructs predecessor→successor (INV-ROUTE-02) |
| Client address (at any node) | OBS-C5 |
| Destination address or hostname (at the exit, beyond aggregate counters) | OBS-C5 |
| Key material, or any value derived from it | — |
| Payload content or length beyond the fixed cell size | INV-WIRE-01 |
| Delay value applied to a specific packet | Delay class inference (Threat Model R7) |

### 2.1 The `op_id` model

`op_id` identifies **one processing operation on one node**. It is generated at operation start,
discarded at operation end, and never transmitted. It permits a diagnostician to reassemble the steps of
a single packet's handling *on that node* — which is what debugging actually requires — without creating
anything that correlates across hops.

An `op_id` on node A and an `op_id` on node B have no relationship and cannot be joined. This is
intentional and is not a defect to be worked around.

### 2.2 Levels and retention

| Level | Content | Default | Retention |
|---|---|---|---|
| `ERROR` | Operational failures requiring attention | On | 30 days |
| `WARN` | Degraded conditions | On | 14 days |
| `INFO` | Lifecycle events — start, stop, epoch rollover, membership refresh | On | 7 days |
| `DEBUG` | Per-operation detail with `op_id` | **Off** | **Not persisted** — memory ring buffer only |
| `TRACE` | Development only | **Off; unavailable in release builds** | None |

**`DEBUG` and `TRACE` MUST NOT be enabled on a production node carrying real traffic.** The installer
and the operator guide state this; the release build omits `TRACE` entirely.

---

## 3. Identifier scopes

The task specification asks for correlation, session, circuit, and packet identifiers. Each is provided
at the only scope where it does not violate OBS-C1.

| Identifier | Scope | Where available | Persisted |
|---|---|---|---|
| **Correlation ID** | One operator action (install, upgrade, registration) | Operator tooling, authority | Yes — no traffic association |
| **Session ID** | **Client-local only.** One client session | Client diagnostics | No |
| **Circuit ID** | **Client-local only.** The client legitimately knows its own path | Client diagnostics | No |
| **Packet ID** | **In-process only.** Never logged above `DEBUG`, never persisted, never transmitted | Node memory ring buffer | **No** |
| **`op_id`** | One node-local processing operation | Node `DEBUG` | No |

**Why the client is different.** The client already knows its own circuit and its own destinations —
telemetry cannot tell it anything it does not have. Client-side diagnostics may therefore be rich. Node
telemetry may not, because a node learning its own flow's shape is a node that could report it.

---

## 4. Metrics

**Model:** counters and histograms, aggregate only. **No per-circuit, per-peer, or per-flow labels.**

### 4.1 Permitted metrics

| Metric | Type | Labels | Purpose |
|---|---|---|---|
| `packets_processed_total` | Counter | `role`, `outcome` | Throughput and discard rate |
| `packets_discarded_total` | Counter | `role`, `reason` | Failure-class distribution |
| `replay_rejections_total` | Counter | `role` | Replay pressure |
| `epoch_rejections_total` | Counter | `role` | Clock health signal |
| `handshake_rejections_total` | Counter | `stage` | Pre-auth rejection efficacy (INV-AUTH-04) |
| `queue_depth` | Gauge | `role` | Congestion (aggregate; ADR-016) |
| `queue_discards_total` | Counter | `role` | Congestion |
| `replay_state_bytes` | Gauge | `role` | **INV-TIME-02 conformance** — must not scale with sessions |
| `epoch_current` | Gauge | — | Rollover verification |
| `membership_version` | Gauge | — | Freshness |
| `membership_verification_failures_total` | Counter | `reason` | Trust health |
| `clock_offset_seconds` | Gauge | — | Time sync health |
| `node_state` | Gauge | `state` | Lifecycle |
| `exit_flows_active` | Gauge | — | Exit capacity (**aggregate only**) |
| `exit_policy_rejections_total` | Counter | `rule_class` | Policy efficacy; operator protection |

### 4.2 Prohibited metrics

| Prohibited | Why |
|---|---|
| Any metric labelled by peer address | Reconstructs adjacency (OBS-C1) |
| Any metric labelled by circuit | Linking oracle |
| Per-destination counters at the exit | OBS-C5 |
| Latency histograms per peer | Timing correlation input |
| Bandwidth per client | Client fingerprinting |

**`replay_state_bytes` deserves note:** it exists specifically so that INV-TIME-02 conformance is
observable in production. If it scales with session count, a confirmed defect has regressed.

---

## 5. Distributed tracing — scope limitation

**Cross-node distributed tracing is prohibited.** A trace spanning hops is, by definition, a record of
which inbound packet became which outbound packet. It is the linking oracle INV-ROUTE-02 forbids,
implemented in an external system with its own retention and access model.

| Tracing scope | Permitted |
|---|---|
| Within one node, one operation (`op_id`) | ✅ Yes, `DEBUG`, non-persisted |
| Within the client, across its own path | ✅ Yes — client already knows its path |
| Across nodes | ❌ **Prohibited** |
| Across the authority↔operator workflow | ✅ Yes — no traffic association |

**Consequence, stated plainly:** it is not possible to trace a packet end-to-end through the production
network. Diagnosing a cross-hop issue is done by correlating *aggregate* symptoms and by reproducing in
the local test network, where full tracing is available because no real user traffic exists.

This makes some debugging harder. It is the intended trade.

---

## 6. Dashboards

### 6.1 Prometheus

Scrape endpoint bound to **loopback only** (OBS-C3). Where remote collection is required, it traverses an
authenticated out-of-band channel, never the protocol port.

### 6.2 Grafana — panels

| Dashboard | Panels |
|---|---|
| **Node Health** | State, uptime, clock offset, epoch currency, membership version and freshness |
| **Throughput** | Packets processed, discard rate by reason, queue depth |
| **Conformance** | `replay_state_bytes` trend, epoch rejections, handshake rejection ratio |
| **Exit Operations** | Active flows, policy rejections by rule class, per-client quota saturation |
| **Authority** | Signing activity, divergence events, registration queue depth by lifecycle stage |

### 6.3 OpenObserve

Log aggregation for `ERROR`/`WARN`/`INFO` only. `DEBUG` is never shipped off-node.

**Aggregation constraint.** Shipping logs from multiple nodes to one store creates a correlation
opportunity that does not exist on any single node. Because no shipped field crosses a hop boundary
(§2), joins across nodes yield nothing — **this property must be verified, not assumed**, and is a
conformance test (§10).

---

## 7. Alerting

| Alert | Condition | Severity | Response |
|---|---|---|---|
| Clock drift | `clock_offset_seconds` beyond epoch tolerance | **Critical** | Correct time sync; node will reject valid traffic |
| Replay state growth | `replay_state_bytes` correlates with session count | **Critical** | **Conformance regression** — escalate to engineering |
| Membership stale | Version unchanged past expected refresh | High | Verify authority reachability |
| Authority divergence | Below-threshold agreement | **Critical** | Fail closed is automatic; investigate immediately |
| Discard rate spike | Sustained rise in `packets_discarded_total` | Medium | Determine reason class; may be attack or defect |
| Exit policy rejection spike | Sustained rise | Medium | Verify policy; may indicate abuse attempt |
| Queue saturation | Sustained `queue_depth` at capacity | Medium | Capacity issue. **Do not alter delay or observable behaviour** |
| Node state regression | PRODUCTION → PROBATION | High | Health criteria no longer met |

**Alerts MUST NOT include any prohibited field** (§2). An alert payload is a log record and is subject to
the same rules.

---

## 8. Health endpoints

| Endpoint | Binding | Auth | Content |
|---|---|---|---|
| `/health` | **Loopback only** | None needed (loopback) | Liveness: process up |
| `/ready` | **Loopback only** | None needed | Readiness: membership valid, epoch current, clock in tolerance |
| `/metrics` | **Loopback only** | None needed | Prometheus exposition |

**These MUST NOT be exposed on the protocol port or any public interface** (OBS-C3). A reachable health
endpoint is a protocol identifier: a censor who can query `/health` has identified a Zero Protocol node
in one request, defeating the anti-probing property (INV-AUTH-05) that the transport layer provides.

Remote monitoring uses an out-of-band authenticated channel — the operator's own management path — not
the protocol port.

---

## 9. Incident response workflow

```
  DETECT ──► TRIAGE ──► CLASSIFY ──► CONTAIN ──► DIAGNOSE ──► REMEDIATE ──► REVIEW
                            │
              ┌─────────────┼─────────────┐
              ▼             ▼             ▼
        Operational    Conformance    Security
        (capacity,     (invariant     (compromise,
         config)       regression)     active attack)
```

| Class | Definition | Route | Example |
|---|---|---|---|
| **Operational** | Capacity, configuration, environment | Operator | Clock drift, disk pressure |
| **Conformance** | An invariant no longer holds | **Engineering — programme escalation** | `replay_state_bytes` scaling with sessions |
| **Security** | Compromise or active attack | **Security reviewer + authority set** | Suspected key compromise |

**Conformance incidents are not operational incidents.** An operator who observes one must escalate
rather than work around it: the workaround would be an architectural change made in production.

**Key compromise procedure:** revoke identity via authority threshold → retire node → destroy key
material → generate new identity → re-register from PROVISION. Identity is never restored.

**Evidence handling.** Incident evidence inherits OBS-C4/C5: no collection step may capture data the
steady state forbids. "Turn on `DEBUG` and capture everything" is not an available response on a
production node carrying real traffic.

---

## 10. Observability conformance tests

Telemetry is subject to conformance verification like any other subsystem.

| ID | Test | Verifies |
|---|---|---|
| **OBS-T01** | Collect logs from all nodes in a test topology; attempt to join any two records across nodes on any field | OBS-C1 — **MUST yield no correlation** |
| **OBS-T02** | Enumerate metric labels across all roles | No peer, circuit, or destination label exists |
| **OBS-T03** | Probe `/health`, `/ready`, `/metrics` from a non-loopback address | OBS-C3 — MUST be unreachable |
| **OBS-T04** | Compare emitted traffic with telemetry enabled and disabled | OBS-C2 — MUST be indistinguishable |
| **OBS-T05** | Inspect release build for `TRACE` capability | MUST be absent |
| **OBS-T06** | Search persisted logs for prohibited fields (§2) | MUST find none |
| **OBS-T07** | Drive session count up; observe `replay_state_bytes` | INV-TIME-02 — MUST NOT scale |

**OBS-T01 is the primary anchor of this plan.** If two nodes' telemetry can be joined, the observability
design has reconstructed the association the protocol removes.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-31 | Operations Engineering | Initial plan. |
