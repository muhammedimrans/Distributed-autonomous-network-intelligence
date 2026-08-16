# 09 — Implementation Completion Matrix

**Architecture baseline:** Zero Protocol V1.0 (READ ONLY) · **Date:** 2026-07-31

---

## Status legend

| Status | Meaning |
|---|---|
| ✅ **PRESENT** | Code inspected; capability exists and conforms |
| ⚠️ **PARTIAL** | Capability exists; conformance defect confirmed |
| ❌ **ABSENT** | Searched; **no implementation exists** |
| ❓ **NOT VERIFIED** | Not inspected this pass. **Audit gap, not an implementation claim** |

The distinction between ❌ and ❓ is deliberate. Reporting an uninspected requirement as absent would
generate work that may already be done.

---

## EDS-001 — Packet Construction (15 requirements)

| Req | Requirement | Status | Files | Test | Reviewer |
|---|---|---|---|---|---|
| R01 | Constant wire size every link | ⚠️ PARTIAL | `sphinx.rs` | T01 anchor | Security (ext.) |
| R02 | Path-length padding | ❓ | `sphinx.rs` | T02 | Peer |
| R03 | One packet construction | ⚠️ PARTIAL | `sphinx.rs`, `pq_sphinx.rs` | T03 | Arch Liaison |
| R04 | Length-preserving transform | ❌ **ABSENT** | `sphinx.rs` | T04 | Security (ext.) |
| R05 | End-to-end payload integrity only | ❌ **ABSENT** | `sphinx.rs` | T05 | Security (ext.) |
| R06 | Routing auth covers filler | ✅ **PRESENT** (RS-03) | `sphinx.rs` | T06 | Security |
| R07 | Per-hop readability limit | ❓ | `sphinx.rs` | T07 | Security |
| R08 | Instruction carries delay + epoch | ❓ | `sphinx.rs` | — | Peer |
| R09 | Epoch validation | ❓ | `sphinx.rs` | T08 | Peer |
| R10 | Replay rejection | ⚠️ PARTIAL | `replay.rs` | T09 | Security |
| R11 | Category concealed | ❓ | `sphinx.rs` | T10 | Security |
| R12 | Delay rejection, no clamp | ❓ | `node.rs` | T11 | Peer |
| R13 | No abnormal termination | ⚠️ **PARTIAL** — 9 `panic!` present | `sphinx.rs` | T12 | Security |
| R14 | Indistinguishable rejection | ❓ | `node.rs` | T13 | Security (ext.) |
| R15 | PQ routing non-negotiable | ⚠️ PARTIAL | `pq_sphinx.rs` | — | Security |

**1 present · 5 partial · 2 absent · 7 not verified**

## EDS-002 — Circuit Lifecycle (15)

| Req | Requirement | Status | Files | Test |
|---|---|---|---|---|
| R01 | No linkage state | ❌ **ABSENT** — 33 route-table refs | `node.rs` | — |
| R02 | Network-wide weights | ❓ | `router.rs` | T02 |
| R03 | Fail on unauthenticated hop | ❌ **ABSENT** — fallback present | `daemon.rs` | T03 anchor |
| R04 | No relaxed retry | ❌ **ABSENT** | `daemon.rs` | T03 |
| R05 | Paths for isolation | ❌ **ABSENT** | `daemon.rs` | — |
| R06 | Liveness in schedule | ❓ | `daemon.rs` | T04 |
| R07 | No local weighting | ❓ | `reputation.rs` | T02 |
| R08–R10 | Rotation, unobservable, key destruction | ❓ | `daemon.rs` | T05, T06 |
| R11–R14 | Fail-closed, no degradation, surface, independent re-select | ❓ | `daemon.rs` | T07–T10 |
| R15 | Entry pinning, sampled set | ⚠️ PARTIAL | `guard.rs` | T11 |

**0 present · 2 partial · 4 absent · 9 not verified**

## EDS-003 — Reply Path (12)

| Req | Requirement | Status | Files | Test |
|---|---|---|---|---|
| R01 | Return shares geometry | ❌ **ABSENT** | `node.rs` | T02 |
| R02 | Per-hop transform | ❌ **ABSENT** — verbatim forwarding (RS-02) | `node.rs` | T01 anchor |
| R03 | Reverse routing in-packet | ❌ **ABSENT** — 0 refs | — | T03 |
| R04 | Single-use | ❌ ABSENT | — | T04 |
| R05 | O(1) key selection | ❌ ABSENT | `daemon.rs` | T05 |
| R06 | Return authenticated | ⚠️ PARTIAL | `node.rs` | T06 |
| R07–R11 | Rung supply, no signal, silent stall, no fallback, not inferable | ❌ ABSENT | — | T07–T10 |
| R12 | Reverse replay rejection | ❓ | `replay.rs` | — |

**0 present · 1 partial · 10 absent · 1 not verified — lowest coverage in the programme**

## EDS-004 — Congestion (14)

| Req | Requirement | Status | Test |
|---|---|---|---|
| R01–R03 | Flow-blind rule, no signal, bounded queue | ❓ | T01–T03 |
| R04, R05 | No load-dependent delay or behaviour | ❓ | T04, T05 |
| R06 | Continuous estimator | ❌ ABSENT | T08b |
| R06a–R06c | Epoch-gated, unsynchronised, hysteresis | ❌ **ABSENT** — 0 `decision_epoch` refs | T08, T08a |
| R06d | Bounded emergency descent | ❌ ABSENT | T08c |
| R07–R10 | No protection change, no selection input, capacity advertisement, indistinguishable discard | ❓ | T06, T07, T09 |

**0 present · 0 partial · 5 absent · 9 not verified**

## EDS-005 — Authority System (13)

| Req | Requirement | Status | Files | Test |
|---|---|---|---|---|
| R01 | Reject below-threshold membership | ⚠️ **PARTIAL** — single-authority signature verified | `directory.rs` | T01 |
| R02 | **No unsigned path** | ✅ **PRESENT** — `:258–264`, `:310` (`ZP-C-42` closed) | `directory.rs` | T03 |
| R03 | Keys ship with client, no TOFU | ❓ | `config.rs` | T10 |
| R04, R05 | Validity window, monotonic version | ❓ | `directory.rs` | T05, T06 |
| R06 | **≥3 trust roots, refuse below** | ❌ **ABSENT** (C19) | — | T04 |
| R07 | Authority independence | ❌ ABSENT | — | — |
| R08 | Fail-closed on divergence | ❌ ABSENT | — | T07 |
| R09 | Discovery is not trust | ❓ | `dht.rs` | T08 |
| R10 | Response size bounded | ❓ | `dht.rs` | T09 |
| R11 | Records authenticated, revocable | ⚠️ PARTIAL | `node_ads.rs` | — |
| R12 | No paths without membership | ❓ | `daemon.rs` | T11 |
| R13 | Epoch key material distinct | ❓ | `crypto.rs` | — |

**1 present · 3 partial · 3 absent · 6 not verified**

## EDS-006 — Traffic Shaping (18)

| Req | Requirement | Status | Test |
|---|---|---|---|
| R01 | Rate independent of traffic | ❌ **ABSENT** — additive (RS-04) | T01 anchor |
| R02 | No off-schedule emission | ❌ **ABSENT** | T02 anchor |
| R03 | Dummy when queue empty | ❌ ABSENT | — |
| R04 | Memoryless, non-periodic | ❌ **ABSENT** — fixed interval | T03 |
| R05–R07 | Geometric ladder, bounded rungs, adjacent only | ❌ **ABSENT** — 0 refs | T04, T05 |
| R08, R09, R09a | Epoch-gated ascent/descent, hysteresis, emergency | ❌ ABSENT | T06 |
| R10, R11 | Dwell, no clock alignment | ❌ ABSENT | T07 |
| R12, R13 | Rung by volume, identical per level | ❌ ABSENT | T08 |
| R14, R15 | Cover indistinguishable, client-originated | ⚠️ PARTIAL | T09, T10 |
| R16 | Returned cover | ❌ ABSENT | T11 |
| R17 | Rung-coupled supply | ❌ ABSENT | T12 |
| R18 | Keepalives folded | ❌ ABSENT | T13 |

**0 present · 1 partial · 17 absent — the largest single gap**

## EDS-007 — Client Behaviour (15)

| Req | Requirement | Status | Files | Test |
|---|---|---|---|---|
| R01 | Containment survives termination | ❓ — kill switch present (42 refs), persistence unverified | `tun.rs` | T01 anchor |
| R02 | No tunnel without containment | ❓ | `daemon.rs` | T02 |
| R03 | Removed only on clean shutdown | ❓ | `daemon.rs` | T03 |
| R04 | All address families | ❓ | `tun*.rs` | T04 |
| R05 | Event-driven enforcement | ⚠️ PARTIAL — polling watchdog | `tun_windows.rs` | T05 |
| R06 | Level-independent containment | ❓ | `daemon.rs` | T06 |
| R07, R08 | No auto change, human-confirmed | ❓ | `ipc.rs` | T07, T08 |
| R09, R10 | Transition sequence, new entry | ❓ | `daemon.rs` | T09 |
| R11 | Network-wide weights | ❓ | `router.rs` | T10 |
| R12 | Context isolation | ❌ **ABSENT** | — | T11 |
| R13–R15 | Surface conditions, invariant cadence, no paths without membership | ❓ | `daemon.rs` | T12–T14 |

**0 present · 1 partial · 1 absent · 13 not verified — highest NOT VERIFIED density; needs a dedicated pass**

## EDS-008 — Relay Behaviour (15)

| Req | Requirement | Status | Files | Test |
|---|---|---|---|---|
| R01 | Stateless per-packet | ⚠️ PARTIAL | `node.rs` | — |
| R02 | No linkage state | ❌ **ABSENT** — 33 refs | `node.rs` | T01 anchor |
| R02a | Permitted operational state only | ❌ ABSENT | `node.rs` | T01 |
| R03 | Delay rejection, no clamp | ❓ | `node.rs` | T02 |
| R04 | Reject outside validity | ❓ | `replay.rs` | — |
| R05 | Node-global replay | ❌ **ABSENT** — per-session (RS-07) | `node.rs` | T03 anchor |
| R06, R07 | Wholesale discard, no persistence dependence | ❓ | `replay.rs` | T04, T05 |
| R08 | Indistinguishable rejection | ❓ | `node.rs` | T06 |
| R09 | Cheap pre-auth rejection | ❓ | `node.rs` | T07 |
| R10 | Cover indistinguishable | ❓ | `node.rs` | T08 |
| R11 | No abnormal termination | ⚠️ PARTIAL — 3 `panic!` | `node.rs` | T09 |
| R12, R13 | No load-dependent behaviour, no delay advertisement | ❓ | `node.rs` | T10, T11 |
| R14 | Epoch grace and destruction | ❓ | `node.rs` | T12 |

**0 present · 3 partial · 3 absent · 9 not verified**

## EDS-009 — Exit Behaviour (14)

| Req | Requirement | Status | Files | Test |
|---|---|---|---|---|
| R01, R02 | Single enforcement point, no duplication | ❓ — `ZP-H-64` suggests divergence | `forwarder.rs` | T01 anchor |
| R03 | Fail closed | ❓ | `forwarder.rs` | T02 |
| R04–R06 | Context isolation, definition, level-independent | ❌ **ABSENT** | — | T03, T04 |
| R07 | Per-client quotas | ❓ | `forwarder.rs` | T05 |
| R08 | Randomised attributes | ❌ **ABSENT** — sequential (RS-08) | `forwarder.rs` | T06 anchor |
| R09, R10 | Exit-side resolution, per-context | ⚠️ PARTIAL — `dns.rs` is client-side | `dns.rs` | T07, T08 |
| R11 | Exit does not learn client address | ❓ | `forwarder.rs` | T09 |
| R12 | Return authenticated | ⚠️ PARTIAL | `forwarder.rs` | T10 |
| R13 | Policy enforced where claimed | ❓ | `forwarder.rs` | — |
| R14 | No egress at prohibiting level | ❌ ABSENT | — | T11 |

**0 present · 2 partial · 5 absent · 7 not verified**

---

## Aggregate

| EDS | Reqs | ✅ | ⚠️ | ❌ | ❓ | Coverage |
|---|---:|---:|---:|---:|---:|---:|
| EDS-001 | 15 | 1 | 5 | 2 | 7 | ~35% |
| EDS-002 | 15 | 0 | 2 | 4 | 9 | ~15% |
| EDS-003 | 12 | 0 | 1 | 10 | 1 | **~5%** |
| EDS-004 | 14 | 0 | 0 | 5 | 9 | ~10% |
| EDS-005 | 13 | 1 | 3 | 3 | 6 | ~30% |
| EDS-006 | 18 | 0 | 1 | 17 | 0 | **~3%** |
| EDS-007 | 15 | 0 | 1 | 1 | 13 | ~20% |
| EDS-008 | 15 | 0 | 3 | 3 | 9 | ~20% |
| EDS-009 | 14 | 0 | 2 | 5 | 7 | ~15% |
| **Total** | **131** | **2** | **18** | **50** | **61** | **~17%** |

**Verified conforming: 2 of 131.** Verified absent: 50. Not inspected: 61.

**61 requirements were not verified this pass.** That is the audit's own largest gap and closing it is
work item one of the next audit cycle. It is reported as an audit limitation, not as an implementation
result.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-31 | Audit team | Initial matrix. |
