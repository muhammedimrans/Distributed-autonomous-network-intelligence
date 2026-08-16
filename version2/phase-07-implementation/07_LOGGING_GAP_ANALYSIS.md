# 07 — Logging and Observability Gap Analysis

**Baseline documents:** `OBSERVABILITY_AND_DIAGNOSTICS_PLAN.md`, `DEVELOPER_PLATFORM_GUIDE.md`,
`OPERATIONS_AND_DEPLOYMENT_PLAN.md` · **Date:** 2026-07-31

---

## 1. Summary

| Area | Status |
|---|---|
| Structured logging | **VERIFIED ABSENT** |
| Log field discipline | **VIOLATED** — confirmed at `node.rs:1814` |
| Metrics endpoint | **PRESENT and correctly bound** |
| Health endpoints | **PRESENT and correctly bound** |
| Metric label discipline | **NOT VERIFIED** |
| Dashboards | **VERIFIED ABSENT** |
| Alerting | **VERIFIED ABSENT** |
| Observability tests | **VERIFIED ABSENT** |

---

## 2. Logging mechanism

| Requirement | Required | Actual |
|---|---|---|
| Structured records | Key-value, machine-parseable | **1,916 free-text print calls** |
| Framework | Structured logging library | **None** — no `tracing`, `log`, or `slog` dependency |
| Levels | ERROR/WARN/INFO/DEBUG/TRACE with policy | **None** — all output is unconditional |
| `TRACE` absent from release builds | Required | **N/A** — no level system exists |
| Retention policy | Per level | **None** |

**Breakdown:** 721 `eprintln!` + 1,195 `println!` = **1,916 call sites**.

| Module | `eprintln!` |
|---|---:|
| `daemon.rs` | 181 |
| `node.rs` | 131 |
| `main.rs` | 118 |
| `tun_windows.rs` | 100 |
| `socks5.rs` | 19 |

Because no level system exists, **there is no way to disable diagnostic output in production**. The
observability plan's requirement that `DEBUG` be off by default and never persisted cannot currently be
satisfied — everything is always on.

---

## 3. Prohibited-field violations

### 3.1 Confirmed violation — D-09

**`src/node.rs:1814`**

```
eprintln!("[{}] ◀  MSG_RELAY reply cid={} from={} (stored_downstream={:?}) → upstream={}", ...)
```

This single record contains a **circuit identifier**, the **inbound peer**, the **stored downstream
peer**, and the **outbound peer**. It reconstructs the complete predecessor→successor association that
INV-ROUTE-02 forbids a relay from *retaining* — and writes it to a persistent, searchable log.

| Prohibited field (plan §2) | Present |
|---|---|
| Circuit identifier | **Yes** — `cid=` |
| Peer address paired with another peer address | **Yes** — `from=` and `upstream=` |

**Severity: High.** This is the exact failure mode the observability plan exists to prevent. Rule O-1
("identifiers never cross a hop boundary") is violated within a single record.

### 3.2 Broader exposure

| Check | Count |
|---|---:|
| Log statements containing a circuit identifier | 17 |
| Log statements containing a peer/socket address | 103 |
| Log statements pairing two peer references | 5 (2 in protocol paths) |

The 103 single-peer statements are **not individually violations** — logging one peer does not create a
linkage. They are recorded because a structured-logging migration must not consolidate them into records
that pair peers.

### 3.3 Diagnostic instrumentation in the datapath

`REPLY_DIAG` and `L2_ICMP_TRACE` appear at **10 sites in `daemon.rs`**. These are per-packet diagnostics
in a hot path with no level gating. Beyond the field-discipline concern, per-packet synchronous output
is a throughput and timing-behaviour risk against INV-COVER-02.

---

## 4. Metrics

### 4.1 What exists — **positive finding**

| Component | Evidence |
|---|---|
| `metrics.rs` (374 LoC) | `/health`, `/metrics`, `/stats`, `/version`; Prometheus rendering |
| `node_monitor.rs` (412 LoC) | Prometheus exposition; health check |
| **Loopback binding** | `metrics.rs:269` → `127.0.0.1:9091`; `node_monitor.rs:323` → `127.0.0.1` |

**OBS-C3 is SATISFIED.** Health and metrics endpoints bind to loopback only, so a censor cannot identify
a node by querying them. This is a correct and non-obvious implementation decision and it is recorded as
such.

### 4.2 Gaps

| Requirement | Status |
|---|---|
| Metric label allowlist (no peer/circuit/destination labels) | **NOT VERIFIED** — must be audited before the plan can be claimed satisfied |
| `replay_state_bytes` gauge | **VERIFIED ABSENT** — this is the metric that makes INV-TIME-02 conformance observable |
| `clock_offset_seconds` | **NOT VERIFIED** |
| `membership_version` / verification failures | **NOT VERIFIED** |
| `exit_policy_rejections_total` | **NOT VERIFIED** |
| Telemetry decoupled from protocol traffic events | **NOT VERIFIED** |

---

## 5. Dashboards, alerting, incident response

| Item | Status |
|---|---|
| Grafana dashboards (5 required) | **VERIFIED ABSENT** — no dashboard definitions in the repository |
| OpenObserve configuration | **VERIFIED ABSENT** |
| Alert definitions (8 required) | **VERIFIED ABSENT** |
| Incident response runbook | **VERIFIED ABSENT** |
| Three-class incident routing | **VERIFIED ABSENT** |

`operational_monitor.rs` (1,021 LoC) and `network_status.rs` (260 LoC) provide readiness assessment and
status snapshots. These are **adjacent to** but not the same as the dashboard and alerting layer the
operations plan specifies.

---

## 6. Observability conformance tests

| Test | Purpose | Status |
|---|---|---|
| OBS-T01 | **No cross-node log correlation** | **ABSENT** — and would currently **fail** on D-09 |
| OBS-T02 | Metric label allowlist | ABSENT |
| OBS-T03 | Endpoints unreachable off-host | ABSENT — would likely **pass** given §4.1 |
| OBS-T04 | Telemetry does not alter traffic | ABSENT |
| OBS-T05 | No `TRACE` in release build | ABSENT |
| OBS-T06 | No prohibited fields in persisted logs | ABSENT — would currently **fail** on D-09 |
| OBS-T07 | `replay_state_bytes` session-independent | ABSENT — metric does not exist |

**0 of 7 present. Two would fail today if written.**

---

## 7. Coverage

| Dimension | Coverage |
|---|---:|
| Structured logging | **0%** |
| Log field discipline | **Violated** |
| Metrics infrastructure | **60%** |
| Endpoint binding discipline | **100%** |
| Metric completeness | ~30% |
| Dashboards | **0%** |
| Alerting | **0%** |
| Observability tests | **0%** |
| **Overall observability** | **~25%** |

---

## 8. Recommended order

1. **Redact `node.rs:1814`** — 0.5 pts, removes an active invariant violation. Do this first.
2. **Remove `REPLY_DIAG` / `L2_ICMP_TRACE`** — 0.5 pts.
3. **Add `replay_state_bytes`** — makes INV-TIME-02 observable in production.
4. **Audit metric labels** — confirm or refute the allowlist assumption.
5. **Adopt structured logging** — 4 pts, migrate 1,916 sites; enables everything downstream.
6. **Prohibited-field CI scan** — prevents recurrence.
7. **OBS-T01–T07** — with T01 and T06 as the acceptance criteria for items 1, 2, 5.
8. Dashboards, alerting, runbook.

Items 1 and 2 together are one point of effort and remove a live invariant violation. They should not
wait for the structured-logging migration.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-31 | Audit team | Initial analysis. D-09 identified. |
