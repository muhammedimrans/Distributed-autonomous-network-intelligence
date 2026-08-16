# Implementation Waves

**Baseline:** Zero Protocol V1.0 (frozen) · **Date:** 2026-08-01
**Traces to:** `phase-07-implementation/10_PHASE7_READINESS_REPORT.md` §6 · `phase-05-engineering-program/IMPLEMENTATION_SCHEDULE.md`

Effort in relative points. **No calendar dates** — the programme has no velocity data, and a
dated plan built on none would be precise and wrong.

---

## Wave overview

```mermaid
gantt
    title Implementation waves (sequence, not calendar)
    dateFormat X
    axisFormat %s
    section Wave 0
    Measurement apparatus (COMPLETE) :done, w0, 0, 11
    section Wave 1
    Cheap drift closures + containment :w1, 11, 22
    section Wave 2
    Trust — authority threshold :w2, 33, 6
    section Wave 3
    Traffic shaping + congestion :w3, 39, 16
    section Wave 4
    Exit + transport :w4, 55, 14
    section Wave 5
    Reply path :w5, 69, 13
    section Wave 6
    Integration + conformance :w6, 82, 8
    section Wave 7
    Operations + installer :w7, 90, 12
```

---

## Wave 0 — Measurement apparatus · **COMPLETE**

**Objective.** Make conformance measurable before changing anything.

| | |
|---|---|
| Subsystems | Conformance harness, regression anchors, observability primitives, fuzz scaffold, local test network |
| Files | `tests/conformance/`, `tests/regression_anchors.rs`, `src/obs.rs`, `fuzz/`, `testnet/` |
| Dependencies | None |
| Delivered | 125-test registry (8/8 self-tests pass) · 11 anchors (1 passing, 10 correctly failing) · `obs.rs` (3/3 pass) · D-09 remediated |
| Outstanding | `CI_ADDITIONS.yml` unapplied — needs a `workflow`-scoped token |

**Completion criteria — met:** all 125 tests registered · 10 protocol anchors failing ·
OBS-T01 passing · zero cross-node log correlation.

---

## Wave 1 — Cheap drift closures and containment

**Objective.** Close five confirmed defects for disproportionately low effort, and remove the
live user-facing harm.

| # | Item | Files | Pts | Anchor |
|---|---|---|---:|---|
| 1.1 | **Client containment** — survives abnormal termination, all address families, event-driven | `tun.rs`, `tun_windows.rs`, `daemon.rs` | 8 | EDS-007·T01 |
| 1.2 | Delete `0x30` handshake fallback | `daemon.rs`, `packet.rs` | 1 | EDS-002·T03 |
| 1.3 | Randomise exit flow attribute allocation | `forwarder.rs` | 1 | EDS-009·T06 |
| 1.4 | Node-global replay state | `replay.rs`, `node.rs` | 2 | EDS-008·T03 |
| 1.5 | Packet length invariance | `sphinx.rs`, `crypto.rs` | 5 | EDS-001·T01 |

| | |
|---|---|
| **Dependencies** | 1.1 independent — **start immediately**. 1.5 depends on epoch material design |
| **Risks** | 1.5 is a cryptographic wire-format change; an error is not a build failure but a protocol that appears to work while being wrong. 1.2 is a deletion but touches three handshake paths |
| **Tests** | 5 anchors flip to PASS · EDS-001 T02–T14 · EDS-002 T03 · EDS-007 T01–T06 · EDS-008 T03–T05 |
| **Benchmarks** | B-3 per-packet CPU (baseline first) · B-4 replay memory — **correctness gate** |
| **CI gates** | `conformance`, `regression-anchors`, `log-field-scan` |
| **Effort** | **17 points** |
| **Completion** | Five anchors passing; `kill -9` mid-transfer yields zero egress on all three platforms |
| **Rollback** | Per-item `git revert`. 1.5 is the only item where rollback requires coordinated node action — stage it behind the others |

---

## Wave 2 — Trust

**Objective.** Remove the single point of total compromise.

| # | Item | Files | Pts |
|---|---|---|---:|
| 2.1 | m-of-n threshold verification | `directory.rs`, `cert.rs` | 2 |
| 2.2 | Ship ≥3 trust roots; C19 bootstrap gate | `config.rs`, `directory.rs` | 1 |
| 2.3 | Fail-closed on divergence | `directory.rs` | 1 |
| 2.4 | Freshness and rollback rejection | `directory.rs` | 1 |
| 2.5 | Discovery-is-not-trust separation | `dht.rs`, `gossip.rs`, `router.rs` | 1 |

| | |
|---|---|
| **Dependencies** | None technical. **Deployment blocked on governance** — three independent authorities |
| **Risks** | Testable only against a synthetic authority set; synthetic testing may miss governance-driven failure modes. Do **not** re-implement unsigned-consensus rejection — `ZP-C-42` is already closed |
| **Tests** | EDS-005 T01–T11 |
| **CI gates** | `conformance` |
| **Effort** | **6 points** |
| **Completion** | Client with <3 roots refuses to bootstrap; divergent authorities produce fail-closed |
| **Rollback** | Configuration revert. **Cannot roll back below the threshold once shipped** — that would reintroduce single-authority trust |

---

## Wave 3 — Traffic shaping and congestion

**Objective.** Deliver the flagship traffic-analysis property, currently absent.

| # | Item | Files | Pts |
|---|---|---|---:|
| 3.1 | Memoryless emission schedule | `mixnet.rs`, `daemon.rs` | 2 |
| 3.2 | **Slot substitution** — remove the arrival→emission edge | `daemon.rs` | 2 |
| 3.3 | Geometric rate ladder | `mixnet.rs`, `privacy.rs` | 2 |
| 3.4 | Epoch-gated transitions with hysteresis | `daemon.rs` | 1 |
| 3.5 | Client-originated cover at every level | `daemon.rs` | 0.5 |
| 3.6 | Returned cover, suppression detection | `daemon.rs`, `node.rs` | 0.5 |
| 3.7 | Congestion estimator / decision / transition separation | `mixnet.rs`, `node.rs` | 5 |
| 3.8 | **Ladder parameter measurement** — long-lead, starts Wave 0 | — | 2 |

| | |
|---|---|
| **Dependencies** | Wave 1 (geometry) |
| **Risks** | **Parameters are unmeasured.** A poor choice reintroduces a fingerprint or renders throughput unusable. If no set satisfies indistinguishability, throughput and mobile viability together, that is an **ARB escalation, not a tuning failure** (ER-02). Three rung-coupled mechanisms first interact here |
| **Tests** | EDS-006 T01–T13 (2 anchors) · EDS-004 T01–T08c |
| **Benchmarks** | B-9 shaping overhead — **headline** · B-2 per-rung throughput · lowest-rung mobile viability |
| **Effort** | **15 points** |
| **Completion** | Emission-rate distribution statistically identical under idle and saturating load; no arrival→emission code path exists |
| **Rollback** | Revertible, but reverting restores a state with **no correlation resistance** — record that explicitly if used |

---

## Wave 4 — Exit and transport

| # | Item | Files | Pts |
|---|---|---|---:|
| 4.1 | Single egress enforcement point | `forwarder.rs`, `socks5.rs` | 2 |
| 4.2 | Fail-closed enforcement | `forwarder.rs` | 1 |
| 4.3 | Activity isolation by registrable domain | `forwarder.rs`, `daemon.rs` | 2 |
| 4.4 | Per-client quotas | `forwarder.rs` | 1 |
| 4.5 | Exit-side resolution, per-context isolated | `dns.rs`, `forwarder.rs` | 1 |
| 4.6 | Retire mimicry framing on the datagram path | `morphing.rs`, `transport.rs` | 2 |

| | |
|---|---|
| **Dependencies** | Wave 1 (paths), Wave 3 (context demand interacts with rung) |
| **Risks** | Isolation multiplies concurrent path demand and **may be unsatisfiable under diversity constraints at current node count** — the surfaced-condition path may become the common case (ER-04). Registrable-domain rule set distribution undecided |
| **Tests** | EDS-009 T01–T11 (2 anchors) · EDS-008 T06, T07 |
| **Effort** | **9 points** |
| **Completion** | Blocked destinations rejected identically on every path; attribute distribution uniform |
| **Rollback** | Per-item revert; 4.3 revert removes isolation and must be recorded |

---

## Wave 5 — Reply path

**Objective.** Remediate the most severe confirmed defect.

| # | Item | Files | Pts |
|---|---|---|---:|
| 5.1 | Remove reverse-route tables (33 refs) | `node.rs` | 2 |
| 5.2 | Session-scoped duplex reply header | `sphinx.rs`, `node.rs`, `daemon.rs` | 5 |
| 5.3 | Stateless reverse processing | `node.rs` | 2 |
| 5.4 | Rung-coupled supply | `daemon.rs`, `mixnet.rs` | 2 |
| 5.5 | Silent exhaustion, no signal | `daemon.rs` | 1 |
| 5.6 | O(1) key selection via rotating identifier | `daemon.rs` | 1 |

| | |
|---|---|
| **Dependencies** | Waves 1, 3 — needs geometry **and** the rung |
| **Risks** | **Highest complexity in the programme.** Construction adopted from an external specification; adaptation is where such designs acquire defects. Supply rate for asymmetric traffic unestablished — under-supply produces silent stalls misdiagnosed as network faults, creating pressure to add a demand-responsive signal, **which would be a side channel** (ER-07) |
| **Tests** | EDS-003 T01–T10 (1 anchor) |
| **Benchmarks** | B-8 reply path — inbound cost must be **O(1)** |
| **Security review** | **Full external review mandatory** — SR-2, SR-3, SR-4, SR-5, SR-6, SR-7 |
| **Effort** | **13 points** |
| **Completion** | Capture on every return link shows differing bytes; relay state inspection shows no peer association |
| **Rollback** | **Single-stage migration — no interim posture exists** (E-01 rejected it). Reverting restores a total return-path break; treat as a coordinated action |

---

## Wave 6 — Integration and conformance

| | |
|---|---|
| **Objective** | Prove conformance to the frozen architecture |
| **Subsystems** | All; plus EDS-007 remainder (level transitions, context mapping, surfaced conditions) |
| **Dependencies** | Waves 1–5 |
| **Risks** | A conformance failure here may trace to an architectural ambiguity requiring ARB escalation, stalling the wave. Rung-coupled mechanisms exercised together for the first time |
| **Tests** | **All 125 compliance tests · all 11 anchors** · adversarial harness · statistical invariant tests |
| **Benchmarks** | Full nine-family suite against gates |
| **Effort** | **8 points** |
| **Completion** | 125/125 compliance · 11/11 anchors · zero fuzz crashes · eight security reviews signed |
| **Rollback** | N/A — verification only |

---

## Wave 7 — Operations and installer

| # | Item | Pts |
|---|---|---:|
| 7.1 | Structured logging migration (1,916 call sites) | 4 |
| 7.2 | `replay_state_bytes`, metric label audit | 1 |
| 7.3 | Dashboards, alerting, incident runbook | 4 |
| 7.4 | Interactive installer `zpctl setup` | 4 |
| 7.5 | Authority registration workflow | 2 |
| 7.6 | Probation and promotion engine (9 criteria) | 1 |

| | |
|---|---|
| **Dependencies** | Wave 2 (authority) for 7.4–7.6 |
| **Risks** | 7.1 is mechanical but enormous — needs iterative compilation. Promotion must remain criteria-based; relaxing to a duration gate would measure patience rather than conformance (ER-20) |
| **Tests** | OBS-T01–T07 · INST-T01–T10 |
| **Effort** | **16 points** |
| **Completion** | Installer reaches registered, health-verified state in one command |
| **Rollback** | Per-item; 7.1 revertible per module |

---

## Summary

| Wave | Focus | Points | Anchors closed |
|---|---|---:|---:|
| 0 | Measurement | 11 | 1 (OBS-T01) |
| 1 | Cheap drift + containment | 17 | 5 |
| 2 | Trust | 6 | 0 |
| 3 | Shaping | 15 | 2 |
| 4 | Exit + transport | 9 | 2 |
| 5 | Reply path | 13 | 1 |
| 6 | Integration | 8 | — |
| 7 | Operations | 16 | — |
| **Total** | | **95** | **11** |

**Wave 1 closes five anchors for 17 points** — the best value in the programme. **Wave 5
closes one for 13** and is correctly last: it depends on the most and is hardest to get right.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-08-01 | Blueprint | Eight waves with rollback strategies. |
