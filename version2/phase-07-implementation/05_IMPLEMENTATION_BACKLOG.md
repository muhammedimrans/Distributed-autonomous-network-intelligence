# 05 — Implementation Backlog

**Architecture baseline:** Zero Protocol V1.0 (READ ONLY) · **Date:** 2026-07-31
**Format:** GitHub-ready. Epic → Feature → Story → Tasks.

Effort in relative points. `DoD` refers to the eleven-point Definition of Done. Every item names its
required compliance test — an item without one is not workable.

---

## Priority definitions

| Priority | Meaning |
|---|---|
| **P0** | Blocks measurement of progress, or removes live user harm |
| **P1** | Regression anchor, or confirmed drift against an invariant |
| **P2** | Required for V1.0 conformance |
| **P3** | Debt, deferred |

---

## EPIC-13 — Operations & Observability

### F-13-A · Conformance measurement apparatus — **P0**

**Rationale:** no EDS-named test exists and no anchor suite exists. Progress toward V1.0 is currently
unmeasurable. This is the first work.

| Story | Tasks | Pts | Depends | Reviewer | Tests |
|---|---|---:|---|---|---|
| S-A1 Compliance harness executing 125 named tests | Harness; per-test verdict; machine-readable report | 3 | — | Compliance | — |
| S-A2 Ten regression anchors wired, expected-fail | Encode each anchor; CI job; fail-at-entry proof | 2 | S-A1 | Compliance | anchors |
| S-A3 Invariant assertion coverage report | Map 43 invariants to assertions; report gap | 1 | S-A1 | Arch Liaison | — |
| S-A4 CI architecture guard | Fail PRs touching frozen paths | 0.5 | — | Arch Liaison | — |

**DoD:** all 125 tests executable; 10 anchors present and failing; coverage report produced.

### F-13-B · Logging conformance — **P1**

| Story | Tasks | Pts | Depends | Reviewer | Tests |
|---|---|---:|---|---|---|
| S-B1 **Redact `node.rs:1814`** (D-09) | Remove `cid`+`from`+`upstream` pairing | 0.5 | — | Security | OBS-T01 |
| S-B2 Remove `REPLY_DIAG`/`L2_ICMP_TRACE` (D-12) | Delete 10 sites in `daemon.rs` | 0.5 | — | Peer | OBS-T06 |
| S-B3 Adopt structured logging framework | Select; migrate 1,916 print calls | 4 | S-B1 | Peer | OBS-T06 |
| S-B4 Prohibited-field static scan | CI gate on logging call sites | 1 | S-B3 | Security | OBS-T06 |
| S-B5 Metric label allowlist; `replay_state_bytes` | Enforce; add gauge | 1 | — | Security | OBS-T02, T07 |

**DoD + 13-A:** OBS-T01 yields no cross-node correlation.

### F-13-C · Development environment — **P0**

| Story | Tasks | Pts | Depends | Reviewer | Tests |
|---|---|---:|---|---|---|
| S-C1 Local test network (3 authorities + 4 nodes + client) | Topology, bring-up, reset | 3 | — | Peer | — |
| S-C2 Docker topologies (**0 exist**) | Per-role images; compose scenarios | 2 | S-C1 | Peer | — |
| S-C3 Fuzzing harness (**0 targets exist**) | Targets for every parser; corpus; CI | 3 | — | Security | — |
| S-C4 Benchmark harness (**0 exist**) | Nine families; baseline capture | 2 | — | Performance | — |

---

## EPIC-08 — Client Behaviour (containment subset) — **P0**

**Rationale:** the only work that removes live user harm and has no dependencies.

| Story | Tasks | Pts | Depends | Reviewer | Tests |
|---|---|---:|---|---|---|
| S-08-1 Containment survives abnormal termination ×3 platforms | Platform enforcement outside process lifetime | 3 | — | Security (ext.) | EDS-007·T01 **anchor** |
| S-08-2 All address families contained | Coverage; disable uncontainable | 1 | S-08-1 | Security | T04 |
| S-08-3 Event-driven enforcement | Replace polling | 1 | S-08-1 | Peer | T05 |

---

## EPIC-02 — Packet Construction — **P1**

| Story | Tasks | Pts | Depends | Reviewer | Tests |
|---|---|---:|---|---|---|
| S-02-1 Length-preserving payload transform (D-05) | Replace per-hop AEAD; end-to-end tag | 2 | F-13-A | Security (ext.) | T01 **anchor**, T04, T05 |
| S-02-2 Path-length padding | Pad to raised `MAX_HOPS` | 1 | S-02-1 | Peer | T02 |
| S-02-3 Epoch carriage and validation | Reject outside window | 1 | EDS-005 | Peer | T08, T09 |
| S-02-4 Delay rejection, no clamp | Threshold reject | 0.5 | — | Peer | T11 |
| S-02-5 **Remove panic constructs** (S-02) | 30 asserts, 9 panic!, 16 expect | 0.5 | — | Security | T12 |

---

## EPIC-06 — Authority System — **P1**

| Story | Tasks | Pts | Depends | Reviewer | Tests |
|---|---|---:|---|---|---|
| S-06-1 m-of-n threshold verification (D-11) | Multi-signature over consensus | 2 | — | Security (ext.) | T01, T02 |
| S-06-2 Ship ≥3 trust roots; C19 bootstrap gate | Refuse below threshold | 1 | S-06-1 | Security | T04 |
| S-06-3 Fail-closed divergence | No majority selection | 1 | S-06-1 | Security | T07 |
| S-06-4 Freshness and rollback rejection | Validity window; monotonic version | 1 | — | Peer | T05, T06 |
| S-06-5 Discovery-is-not-trust | Gate selection on attestation | 1 | — | Security | T08 |

**Note:** `ZP-C-42` is already closed in `directory.rs`. Do not re-implement signed-consensus rejection.

---

## EPIC-09 — Relay Behaviour — **P1**

| Story | Tasks | Pts | Depends | Reviewer | Tests |
|---|---|---:|---|---|---|
| S-09-1 Node-global replay state (D-07) | Single instance; epoch discard | 2 | S-02-3 | Security | T03 **anchor**, T04 |
| S-09-2 Pre-authentication rejection | Cheap check before PK work | 2 | — | Security | T07 |
| S-09-3 Indistinguishable rejection | No distinguishing response | 1 | S-09-2 | Security (ext.) | T06 |
| S-09-4 Remove load-dependent behaviour | Constant observable behaviour | 1 | — | Peer | T10 |
| S-09-5 Epoch grace and destruction | Retain then destroy | 1 | EDS-005 | Security | T08 |

---

## EPIC-03 — Circuit Lifecycle — **P1**

| Story | Tasks | Pts | Depends | Reviewer | Tests |
|---|---|---:|---|---|---|
| S-03-1 **Delete `0x30` fallback** (D-04) | Remove branch; hard-fail | 1 | — | Security (ext.) | T03 **anchor** |
| S-03-2 Network-wide selection weights | Uniform across clients | 1 | EDS-005 | Peer | T02 |
| S-03-3 Liveness in emission schedule | Fold into schedule | 1 | EDS-006 | Peer | T04 |
| S-03-4 Rotation, unobservable | Interval + volume | 1 | — | Peer | T05 |
| S-03-5 Fail-closed recovery | Independent re-selection | 1 | — | Security | T07, T10 |

---

## EPIC-07 — Traffic Shaping — **P1**

| Story | Tasks | Pts | Depends | Reviewer | Tests |
|---|---|---:|---|---|---|
| S-07-1 Memoryless emission schedule (D-03) | Replace fixed interval | 2 | F-13-A | Security | T03 |
| S-07-2 **Slot substitution** | Remove arrival→emission edge | 2 | S-07-1 | Security (ext.) | T01, T02 **anchors** |
| S-07-3 Geometric ladder | Fixed ratio; bounded rungs | 2 | S-07-1 | Peer | T04, T05, T08 |
| S-07-4 Epoch-gated transitions, hysteresis | Decision epochs | 1 | S-07-3 | Peer | T06, T07 |
| S-07-5 Client cover at every level | Client-originated | 0.5 | S-07-2 | Peer | T09, T10 |
| S-07-6 Returned cover, suppression detection | Loop back | 0.5 | S-07-5 | Peer | T11 |
| S-07-7 Fold keepalives | Into schedule | 0.5 | S-07-1 | Peer | T13 |
| S-07-8 **Ladder parameter measurement** | Long-lead; start now | 2 | S-C4 | Performance | — |

---

## EPIC-05 — Congestion — **P2**

| Story | Tasks | Pts | Depends | Reviewer | Tests |
|---|---|---:|---|---|---|
| S-05-1 Flow-blind discard rule | Enumerable inputs | 1 | — | Security | T01, T02 |
| S-05-2 Continuous estimator | Loss, delay trends | 1.5 | S-07-3 | Peer | T08b |
| S-05-3 Epoch-gated decision logic | Read estimate at epochs | 1.5 | S-07-4 | Security | T08, T08a |
| S-05-4 Bounded emergency descent | Rare, unpredictable | 1 | S-05-3 | Security | T08c |

---

## EPIC-10 — Exit Behaviour — **P1**

| Story | Tasks | Pts | Depends | Reviewer | Tests |
|---|---|---:|---|---|---|
| S-10-1 **Randomise flow attributes** (D-08) | Uniform from shared pool | 1 | — | Security | T06 **anchor** |
| S-10-2 Single egress enforcement point | All paths traverse | 2 | — | Security (ext.) | T01 **anchor** |
| S-10-3 Fail-closed enforcement | No egress if unevaluable | 1 | S-10-2 | Security | T02 |
| S-10-4 Activity isolation | Registrable-domain contexts | 2 | EDS-002, EDS-007 | Security | T03, T04 |
| S-10-5 Per-client quotas | Fair-share reclamation | 1 | — | Peer | T05 |
| S-10-6 Exit-side resolution, per-context | Isolated state | 1 | S-10-4 | Security | T07, T08 |

---

## EPIC-04 — Reply Path — **P1** (largest)

| Story | Tasks | Pts | Depends | Reviewer | Tests |
|---|---|---:|---|---|---|
| S-04-1 **Remove reverse-route tables** (D-06) | 33 refs in `node.rs` | 2 | — | Security (ext.) | T03 |
| S-04-2 Duplex reply header | Reverse routing in-packet | 5 | S-04-1, S-02-1 | Security (ext.) | T01 **anchor**, T02 |
| S-04-3 Stateless reverse processing | Forward model | 2 | S-04-2 | Security (ext.) | T03 |
| S-04-4 Rung-coupled supply | In scheduled emission | 2 | S-07-3 | Security | T07 |
| S-04-5 Silent exhaustion, no signal | No message type | 1 | S-04-4 | Security | T08, T09, T10 |
| S-04-6 Rotating key identifier, O(1) | Replace linear search | 1 | S-04-2 | Peer | T05 |

---

## EPIC-11 — Installer & Node Operations — **P2**

| Story | Tasks | Pts | Depends | Reviewer | Tests |
|---|---|---:|---|---|---|
| S-11-1 Interactive installer (**0 refs exist**) | Consent, detect, acquire, identity, configure | 4 | EDS-005 | Security | INST-T01–T07, T09, T10 |
| S-11-2 Authority registration workflow | Submit, verify, lifecycle | 2 | S-06-1 | Security | INST-T08 |
| S-11-3 Probation and promotion engine | Nine criteria, no time gate | 1 | S-11-2 | Compliance | INST-T08 |

---

## EPIC-12 — Technical Debt — **P3**

| Story | Tasks | Pts | Reviewer |
|---|---|---:|---|
| S-12-1 Split `daemon.rs` (4,676) and `node.rs` (2,961) | ~800 LoC target | 5 | Peer |
| S-12-2 Move `deep_tests.rs`, `level_tests.rs` out of `src/` | 1,883 LoC | 1 | Peer |
| S-12-3 Reduce 318 `unwrap()` on network paths | Deny-lints | 3 | Security |
| S-12-4 Reconcile root documentation with V1.0 | 403 md files; root contradicts `version2/` | 2 | Release Mgr |
| S-12-5 Resolve `accounting.rs` retain-or-remove | 674 LoC, no EDS owner | 1 | Arch Liaison |

---

## Backlog summary

| Epic | Stories | Points | Priority |
|---|---:|---:|---|
| EPIC-13 Operations | 13 | 23 | P0/P1 |
| EPIC-08 Containment | 3 | 5 | P0 |
| EPIC-02 Packet | 5 | 5 | P1 |
| EPIC-06 Authority | 5 | 6 | P1 |
| EPIC-09 Relay | 5 | 7 | P1 |
| EPIC-03 Circuit | 5 | 5 | P1 |
| EPIC-07 Shaping | 8 | 10.5 | P1 |
| EPIC-05 Congestion | 4 | 5 | P2 |
| EPIC-10 Exit | 6 | 8 | P1 |
| EPIC-04 Reply Path | 6 | 13 | P1 |
| EPIC-11 Installer | 3 | 7 | P2 |
| EPIC-12 Debt | 5 | 12 | P3 |
| **Total** | **68** | **106.5** | |

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-31 | Audit team | Backlog derived from audit evidence. |
