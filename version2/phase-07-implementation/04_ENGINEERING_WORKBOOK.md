# 04 — Engineering Workbook

**Architecture baseline:** Zero Protocol V1.0 (READ ONLY) · **Date:** 2026-07-31

Converts the frozen architecture into engineering work, per EDS. Complexity in relative points
(programme scale from `ENGINEERING_MASTER_PLAN.md` §4.1).

---

## EDS-001 — Packet Construction · 3 pts → **revised 5 pts**

**Revision reason:** audit found 30 asserts + 9 `panic!` + 16 `expect` on the network-reachable path in
`sphinx.rs` (S-02). Panic removal was not in the original estimate.

| # | Task | Files | Complexity |
|---|---|---|---|
| T-001-1 | Replace per-hop payload AEAD with length-preserving transform; single end-to-end tag | `sphinx.rs`, `crypto.rs` | 2 |
| T-001-2 | Pad routing block to raised `MAX_HOPS`; make actual path length unobservable | `sphinx.rs` | 1 |
| T-001-3 | Carry epoch in routing instruction; validate current/previous only | `sphinx.rs`, `packet.rs` | 1 |
| T-001-4 | Reject out-of-range delay; **never clamp** | `sphinx.rs`, `node.rs` | 0.5 |
| T-001-5 | Remove panic constructs; add deny-lints on this path | `sphinx.rs` | 0.5 |

**Required tests:** EDS-001·T01–T14. **Anchor: T01** (wire-length invariance).
**Security review:** SR-1, SR-2, SR-4, SR-5, SR-6, SR-7 — external reviewer required.
**Observability:** none new. Remove any per-packet logging introduced during work.
**Acceptance:** byte-identical packet length at every hop, every path length, every category; T06
continues to pass (RS-03 verified it currently does — **do not regress it**).
**Depends on:** EDS-005 (epoch material).

---

## EDS-002 — Circuit Lifecycle · 5 pts

| # | Task | Files | Complexity |
|---|---|---|---|
| T-002-1 | **Delete the `0x30` fallback path** (D-04) | `daemon.rs` | 1 |
| T-002-2 | Apply network-wide selection weights; local observation excludes only | `router.rs`, `directory.rs` | 1 |
| T-002-3 | Carry liveness within the emission schedule | `daemon.rs` | 1 |
| T-002-4 | Rotation on interval and volume, unobservable | `daemon.rs` | 1 |
| T-002-5 | Fail-closed recovery; independent re-selection, no reuse | `daemon.rs`, `router.rs` | 1 |

**Required tests:** EDS-002·T01–T11. **Anchor: T03** (no fallback).
**Security review:** SR-4, SR-5, SR-6 — external reviewer required.
**Acceptance:** inducing handshake failure produces circuit failure, never an alternative exchange.
**Depends on:** EDS-001, EDS-005.

---

## EDS-003 — Reply Path · 13 pts

**Largest item in the programme. Currently 0 source references to the target design.**

| # | Task | Files | Complexity |
|---|---|---|---|
| T-003-1 | **Remove reverse-route tables** (D-06, 33 refs) | `node.rs` | 2 |
| T-003-2 | Implement session-scoped duplex reply header; reverse routing in-packet | `sphinx.rs`, `node.rs`, `daemon.rs` | 5 |
| T-003-3 | Stateless reverse processing using the forward model | `node.rs` | 2 |
| T-003-4 | Rung-coupled supply carried in scheduled emission | `daemon.rs`, `mixnet.rs` | 2 |
| T-003-5 | Silent exhaustion; no signal, no fallback | `daemon.rs` | 1 |
| T-003-6 | Rotating opaque key identifier for O(1) selection | `daemon.rs` | 1 |

**Required tests:** EDS-003·T01–T10. **Anchor: T01** (reply bytes differ per link).
**Security review:** SR-2, SR-3, SR-4, SR-5, SR-6, SR-7 — **full external review mandatory**.
**Observability:** none. Supply state MUST NOT be inferable, including from logs.
**Acceptance:** capture on every return link shows differing bytes; relay state inspection shows no
peer association; inbound cost O(1) in key count.
**Depends on:** EDS-002, EDS-005, EDS-006.

---

## EDS-004 — Congestion Behaviour · 5 pts

| # | Task | Files | Complexity |
|---|---|---|---|
| T-004-1 | Flow-blind discard rule; enumerable inputs | `node.rs`, `mixnet.rs` | 1 |
| T-004-2 | Continuous congestion estimator (loss, delay trends) | `daemon.rs` | 1.5 |
| T-004-3 | Epoch-gated decision logic reading the estimate | `daemon.rs` | 1.5 |
| T-004-4 | Bounded emergency descent — rare, unpredictable | `daemon.rs` | 1 |

**Required tests:** EDS-004·T01–T09 incl. T08a–c.
**Security review:** SR-4, SR-5, SR-6.
**Acceptance:** no code path from congestion observation to rung change; transitions only at epochs.
**Depends on:** EDS-006.

---

## EDS-005 — Authority System · 8 pts → **revised 6 pts**

**Revision reason:** signed consensus with fail-closed rejection is **already implemented**
(`directory.rs:258–264`, `:310`). `ZP-C-42` is closed. Remaining work is the threshold layer.

| # | Task | Files | Complexity |
|---|---|---|---|
| T-005-1 | **m-of-n threshold verification** across an authority set (D-11) | `directory.rs`, `cert.rs` | 2 |
| T-005-2 | Ship ≥3 trust roots; refuse to bootstrap below threshold (C19) | `config.rs`, `directory.rs` | 1 |
| T-005-3 | Fail-closed on divergence; no majority selection | `directory.rs` | 1 |
| T-005-4 | Freshness and monotonic version rejection | `directory.rs` | 1 |
| T-005-5 | Discovery-is-not-trust separation | `dht.rs`, `gossip.rs`, `router.rs` | 1 |

**Required tests:** EDS-005·T01–T11.
**Security review:** SR-2, SR-3, SR-4, SR-5, SR-6, SR-8 — external reviewer required.
**Acceptance:** client with <3 roots refuses to bootstrap; divergent authorities produce fail-closed.
**Depends on:** none technical. **Deployment blocked on governance.**

---

## EDS-006 — Traffic Shaping · 8 pts

**Currently 0 source references to ladder, rung, or decision epoch.**

| # | Task | Files | Complexity |
|---|---|---|---|
| T-006-1 | Memoryless emission schedule replacing fixed interval (D-03) | `mixnet.rs`, `daemon.rs` | 2 |
| T-006-2 | **Slot substitution — remove the arrival→emission edge** | `daemon.rs` | 2 |
| T-006-3 | Geometric rate ladder, fixed ratio, bounded rung count | `mixnet.rs`, `privacy.rs` | 2 |
| T-006-4 | Epoch-gated transitions with mandatory hysteresis | `daemon.rs` | 1 |
| T-006-5 | Client-originated cover at every level | `daemon.rs` | 0.5 |
| T-006-6 | Returned cover with suppression detection | `daemon.rs`, `node.rs` | 0.5 |
| T-006-7 | Fold keepalives into the schedule | `nat.rs`, `daemon.rs` | 0.5 |

**Required tests:** EDS-006·T01–T13. **Anchors: T01, T02.**
**Security review:** SR-4, SR-5, SR-6, SR-7.
**Performance:** headline metric — overhead ratio, per-rung throughput, mobile viability.
**Acceptance:** emission rate distribution identical under idle and saturating load; no arrival→emission
code path exists.
**Depends on:** EDS-001. **Long-lead: parameter measurement starts immediately.**

---

## EDS-007 — Client Behaviour · 8 pts

| # | Task | Files | Complexity |
|---|---|---|---|
| T-007-1 | Containment surviving abnormal termination, all 3 platforms | `tun.rs`, `tun_windows.rs` | 3 |
| T-007-2 | All address families; disable any that cannot be contained | `tun*.rs` | 1 |
| T-007-3 | Event-driven enforcement replacing polling | `tun_windows.rs` | 1 |
| T-007-4 | Human-confirmed level change; reject software origin | `ipc.rs`, `daemon.rs` | 1 |
| T-007-5 | Level transition sequence: teardown, randomised wait, new entry | `daemon.rs` | 1 |
| T-007-6 | Activity context mapping (registrable domain) | `daemon.rs`, `socks5.rs` | 1 |

**Required tests:** EDS-007·T01–T14. **Anchor: T01.**
**Security review:** SR-1, SR-3, SR-5, SR-6.
**Acceptance:** `kill -9` mid-transfer produces zero egress on all three platforms.
**Depends on:** none for T-007-1..3 — **start immediately.**

---

## EDS-008 — Relay Behaviour · 8 pts

| # | Task | Files | Complexity |
|---|---|---|---|
| T-008-1 | Node-global replay state; wholesale epoch discard (D-07) | `replay.rs`, `node.rs` | 2 |
| T-008-2 | Pre-authentication cheap rejection | `node.rs`, `packet.rs` | 2 |
| T-008-3 | Indistinguishable rejection behaviour | `node.rs` | 1 |
| T-008-4 | Remove load-dependent observable behaviour | `node.rs` | 1 |
| T-008-5 | Epoch grace and key destruction | `node.rs`, `crypto.rs` | 1 |
| T-008-6 | **Redact `node.rs:1814`; remove all paired-peer logging** (D-09) | `node.rs` | 1 |

**Required tests:** EDS-008·T01–T12. **Anchors: T01, T03.**
**Security review:** SR-1, SR-2, SR-3, SR-4, SR-6, SR-7, SR-8.
**Acceptance:** replay memory independent of session count; no log record pairs two peers.
**Depends on:** EDS-001, EDS-005.

---

## EDS-009 — Exit Behaviour · 8 pts

| # | Task | Files | Complexity |
|---|---|---|---|
| T-009-1 | Single egress enforcement point every path traverses | `forwarder.rs`, `socks5.rs` | 2 |
| T-009-2 | Fail-closed enforcement | `forwarder.rs` | 1 |
| T-009-3 | Activity isolation by registrable domain | `forwarder.rs`, `daemon.rs` | 2 |
| T-009-4 | Per-client resource quotas | `forwarder.rs` | 1 |
| T-009-5 | **Randomise flow attribute allocation** (D-08) | `forwarder.rs` | 1 |
| T-009-6 | Exit-side resolution, per-context isolated | `dns.rs`, `forwarder.rs` | 1 |

**Required tests:** EDS-009·T01–T11. **Anchors: T01, T06.**
**Security review:** SR-3, SR-4, SR-5, SR-6 — external reviewer required.
**Acceptance:** blocked destinations rejected on every path; attribute distribution uniform.
**Depends on:** EDS-002, EDS-007.

---

## EPIC-13 — Operations & Observability · 21 pts

| # | Task | Files | Complexity |
|---|---|---|---|
| T-013-1 | Adopt a structured logging framework; migrate 1,916 print calls | all | 4 |
| T-013-2 | **Prohibited-field enforcement; redact D-09** | `node.rs`, all | 2 |
| T-013-3 | Remove `REPLY_DIAG`/`L2_ICMP_TRACE` (D-12) | `daemon.rs` | 0.5 |
| T-013-4 | Metric label allowlist; add `replay_state_bytes` | `metrics.rs`, `node_monitor.rs` | 1 |
| T-013-5 | Dashboards and alerting | ops | 2 |
| T-013-6 | Local test network — 3 authorities + 4 nodes + client | new | 3 |
| T-013-7 | Docker topologies (**0 Dockerfiles exist**) | new | 2 |
| T-013-8 | Interactive installer `zpctl setup` (**0 refs exist**) | `node_install.rs`, new | 4 |
| T-013-9 | Authority registration workflow | new | 2 |
| T-013-10 | Probation and promotion engine, 9 criteria | new | 1 |

**Required tests:** OBS-T01–T07, INST-T01–T10. **Operational anchor: OBS-T01.**

---

## Dependency graph

```
  EDS-005 ──┬──► EDS-001 ──┬──► EDS-002 ──┬──► EDS-006 ──┬──► EDS-004
            │              │              │              │
            └──► EDS-008 ◄─┘              ├──► EDS-009   └──► EDS-003
                                          │                     ▲
  EDS-007 (containment) ── independent    └─────────────────────┘
  EPIC-13 (env, logging) ── independent, start immediately
```

**Critical path:** EDS-005 → EDS-001 → EDS-002 → EDS-006 → EDS-003 → EDS-009.
Revised total: **~86 points** (was 71 + 21 EPIC-13, adjusted −2 EDS-005, +2 EDS-001).

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-31 | Audit team | Workbook derived from audit evidence. |
