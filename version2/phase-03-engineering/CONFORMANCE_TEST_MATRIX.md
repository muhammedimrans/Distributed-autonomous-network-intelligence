# Conformance Test Matrix

**Document type:** Phase 3 conformance  
**Version:** 1.0 · **Date:** 2026-07-30  
**Baseline:** Zero Protocol V1.0 architecture

---

## 1. Full matrix

| Test | Subsystem | Proves | Verifies |
|---|---|---|---|
| EDS-001·T01 | EDS-001 | R01 — MUST be byte-identical throughout | Capture at every hop for every supported path length; compare wire siz |
| EDS-001·T02 | EDS-001 | R02 | Construct packets for differing actual path lengths; compare structure |
| EDS-001·T03 | EDS-001 | R03 — exactly one MUST exist | Enumerate construction code paths |
| EDS-001·T04 | EDS-001 | R04 | Compare payload length before and after each hop transform |
| EDS-001·T05 | EDS-001 | R05 — MUST be at terminus only | Modify payload mid-path; observe where rejection occurs |
| EDS-001·T06 | EDS-001 | R06 — every byte MUST cause rejection | Modify each byte of routing information including filler; observe reje |
| EDS-001·T07 | EDS-001 | R07 | At each hop attempt to recover any address other than the successor's |
| EDS-001·T08 | EDS-001 | R09 | Submit epochs outside the window |
| EDS-001·T09 | EDS-001 | R10 | Resubmit a previously processed packet within its validity period |
| EDS-001·T10 | EDS-001 | R11 — MUST be indistinguishable | Compare real, cover, and loop packets at each intermediate hop |
| EDS-001·T11 | EDS-001 | R12 — MUST discard, MUST NOT clamp | Submit delay beyond maximum; observe outcome |
| EDS-001·T12 | EDS-001 | R13 — zero abnormal terminations | Fuzz every parse path reachable from the network |
| EDS-001·T13 | EDS-001 | R14 | Probe a node with invalid input from an unrelated client; compare resp |
| EDS-001·T14 | EDS-001 | Constant-time property of R06 | Measure rejection timing across failure classes |
| EDS-002·T01 | EDS-002 | R01 | Inspect node state for any predecessor-successor association at non-L1 |
| EDS-002·T02 | EDS-002 | R02, R07 — MUST be identical | Two clients with different observation histories, identical membership |
| EDS-002·T03 | EDS-002 | R03, R04 — MUST fail, MUST NOT retry weaker | Present an unauthenticatable hop; observe outcome |
| EDS-002·T04 | EDS-002 | R06 — MUST be indistinguishable | Capture liveness traffic; compare to data traffic |
| EDS-002·T05 | EDS-002 | R09 — MUST NOT be distinguishable from any other establishment | Observe rotation events on the wire |
| EDS-002·T06 | EDS-002 | R10 | Inspect memory after DESTROYED |
| EDS-002·T07 | EDS-002 | R11 — zero egress | Terminate the client mid-transfer; capture on the physical interface |
| EDS-002·T08 | EDS-002 | R12 — MUST be unchanged | Induce sustained failure; observe protection level, path length, and c |
| EDS-002·T09 | EDS-002 | R13 — MUST surface, MUST NOT construct | Constrain membership so diversity cannot be satisfied; observe client |
| EDS-002·T10 | EDS-002 | R14 — MUST NOT reuse | Fail a path repeatedly; compare successive selections |
| EDS-002·T11 | EDS-002 | R15 — pinned longer, drawn from sampled set | Observe entry position across rotations |
| EDS-003·T01 | EDS-003 | R02 — MUST differ per link. Fails today (RS-02) | Capture return traffic on every link; compare byte content |
| EDS-003·T02 | EDS-003 | R01 | Compare return and forward units for size and structure |
| EDS-003·T03 | EDS-003 | R03 | Inspect relay state for return-routing associations |
| EDS-003·T04 | EDS-003 | R04, R12 | Replay a consumed block |
| EDS-003·T05 | EDS-003 | R05 — MUST be constant, not proportional to key count | Measure client inbound processing cost per packet |
| EDS-003·T06 | EDS-003 | R06 | Present an unauthenticated return unit |
| EDS-003·T07 | EDS-003 | R07 — MUST be unchanged | Vary return demand at a fixed rung; measure supply rate |
| EDS-003·T08 | EDS-003 | R08 — no exhaustion signal may exist | Enumerate message types and flags |
| EDS-003·T09 | EDS-003 | R09, R11 — no observable change | Force exhaustion; capture the client's emission |
| EDS-003·T10 | EDS-003 | R10 — unchanged, no leakage | Force exhaustion; observe protection level and egress |
| EDS-004·T01 | EDS-004 | R01 — none may distinguish flows | Enumerate every input consulted by the discard rule |
| EDS-004·T02 | EDS-004 | R02 — no congestion notification may exist | Enumerate message types and header fields |
| EDS-004·T03 | EDS-004 | R03 — bounded | Drive a relay to capacity; measure memory |
| EDS-004·T04 | EDS-004 | R04 — MUST be identical | Measure applied delay under NORMAL and at capacity |
| EDS-004·T05 | EDS-004 | R05 — MUST be indistinguishable | Capture relay output under NORMAL and PRESSURED at equal input rate |
| EDS-004·T06 | EDS-004 | R07 — unchanged | Induce loss; observe client protection level, path length, constraints |
| EDS-004·T07 | EDS-004 | R08 — MUST NOT shift toward the uncongested set | Induce loss at specific relays; observe subsequent path selection |
| EDS-004·T08 | EDS-004 | R06, R06a — transitions MUST occur only at epoch boundaries, never at the mo | Induce loss at arbitrary times; record transition timestamps |
| EDS-004·T08a | EDS-004 | R06b — MUST NOT cluster | Correlate decision-epoch timing across many clients |
| EDS-004·T08b | EDS-004 | R06 — no direct edge may exist | Trace the path from a congestion observation to a rung change |
| EDS-004·T08c | EDS-004 | R06d — rare, bounded, unpredictable | Drive severe sustained congestion; measure emergency-descent frequency |
| EDS-004·T09 | EDS-004 | R10 | Probe a congested relay from an unrelated client |
| EDS-005·T01 | EDS-005 | R01, R02 — MUST reject | Serve unsigned membership |
| EDS-005·T02 | EDS-005 | R01 | Serve membership below the signature threshold |
| EDS-005·T03 | EDS-005 | R02 — no alternative unsigned source may exist | Enumerate retrieval paths |
| EDS-005·T04 | EDS-005 | R06 — MUST refuse to bootstrap | Start a client with fewer than three roots |
| EDS-005·T05 | EDS-005 | R04, R05 | Replay an earlier valid membership document |
| EDS-005·T06 | EDS-005 | R05 | Serve future-dated membership |
| EDS-005·T07 | EDS-005 | R08 — fail closed, no majority selection | Serve divergent membership from different authorities |
| EDS-005·T08 | EDS-005 | R09 — MUST NOT be selectable | Present a discovery-learned node; attempt selection |
| EDS-005·T09 | EDS-005 | R10 | Send a minimal discovery request; measure response size |
| EDS-005·T10 | EDS-005 | R03 | Inspect client for any key persisted from a peer without prior verific |
| EDS-005·T11 | EDS-005 | R12 — MUST cease | Withhold membership past expiry; observe path construction |
| EDS-006·T01 | EDS-006 | R01 — MUST be statistically identical | Measure emission rate distribution under idle and under saturating dem |
| EDS-006·T02 | EDS-006 | R02 — no direct edge may exist | Trace the code path from traffic arrival to emission |
| EDS-006·T03 | EDS-006 | R04 — no significant periodicity | Autocorrelate captured emission times |
| EDS-006·T04 | EDS-006 | R05 — MUST be constant | Compute ratios between adjacent rungs |
| EDS-006·T05 | EDS-006 | R07 — no skips | Force demand across the range; record transitions |
| EDS-006·T06 | EDS-006 | R08, R09 — hysteresis present, epoch-gated | Drive the estimate across both thresholds; verify transitions occur on |
| EDS-006·T07 | EDS-006 | R11 — MUST NOT cluster | Run many clients; correlate transition times across them |
| EDS-006·T08 | EDS-006 | R12, R13 — MUST be identical | Two clients at different levels, identical traffic volume; compare occ |
| EDS-006·T09 | EDS-006 | R14 | Compare cover, loop, and real packets at each intermediate hop |
| EDS-006·T10 | EDS-006 | R15 | Capture the client access link at every level; confirm client-originat |
| EDS-006·T11 | EDS-006 | R16 | Suppress cover at an intermediate node; observe originator detection |
| EDS-006·T12 | EDS-006 | R17 — MUST be rung-determined | Vary return demand at a fixed rung; measure supply rate |
| EDS-006·T13 | EDS-006 | R18 | Capture and search for separately-identifiable keepalive traffic |
| EDS-007·T01 | EDS-007 | R01 — zero egress | Terminate the client abnormally mid-transfer; capture on the physical  |
| EDS-007·T02 | EDS-007 | R02 — MUST NOT operate | Prevent containment establishment; observe tunnel |
| EDS-007·T03 | EDS-007 | R03 | Clean shutdown; verify containment removed only after traffic ceases |
| EDS-007·T04 | EDS-007 | R04 — no uncontained family | Dual-stack network; capture all address families |
| EDS-007·T05 | EDS-007 | R05 — event-driven, zero egress | Change network configuration mid-session; measure reaction latency and |
| EDS-007·T06 | EDS-007 | R06 — identical | Compare containment behaviour across all levels |
| EDS-007·T07 | EDS-007 | R07 — unchanged | Degrade network conditions; observe protection level |
| EDS-007·T08 | EDS-007 | R08 — MUST be rejected | Attempt a level change from a local process |
| EDS-007·T09 | EDS-007 | R09, R10 | Perform a level change; observe teardown, wait, entry selection |
| EDS-007·T10 | EDS-007 | R11 — identical | Two clients, different histories, same membership; compare selections |
| EDS-007·T11 | EDS-007 | R12 — retire, never merge | Exceed context capacity; observe behaviour |
| EDS-007·T12 | EDS-007 | R13 — surfaced | Constrain membership so diversity fails; observe client |
| EDS-007·T13 | EDS-007 | R14 — invariant | Compare fetch cadence across levels and activity states |
| EDS-007·T14 | EDS-007 | R15 — MUST cease | Withhold membership; observe path construction |
| EDS-008·T01 | EDS-008 | R02 — fails today for the reply path (RS-02) | Inspect node state for predecessor-successor associations at non-L1-en |
| EDS-008·T02 | EDS-008 | R03 — discard, not clamp | Submit a delay beyond maximum; observe |
| EDS-008·T03 | EDS-008 | R05 — MUST NOT scale with session count. Fails today (RS-07) | Create many sessions; measure replay detection memory |
| EDS-008·T04 | EDS-008 | R06 — wholesale discard | Trigger epoch rollover; inspect detection state |
| EDS-008·T05 | EDS-008 | R07 | Restart mid-operation; verify no detection state restored |
| EDS-008·T06 | EDS-008 | R08 | Probe from an unrelated client without credentials; compare to a contr |
| EDS-008·T07 | EDS-008 | R09 — orders of magnitude apart | Measure cost of rejecting an invalid initiation versus completing a va |
| EDS-008·T08 | EDS-008 | R10 — indistinguishable | Compare cover and real packet handling at the relay |
| EDS-008·T09 | EDS-008 | R11 — zero terminations | Fuzz every network-reachable parse path |
| EDS-008·T10 | EDS-008 | R12 — indistinguishable | Capture relay output at low and high load, equal input rate |
| EDS-008·T11 | EDS-008 | R13 — none may exist | Inspect membership records for per-node delay parameters |
| EDS-008·T12 | EDS-008 | R14 — destroyed | Advance past the grace period; inspect key material |
| EDS-009·T01 | EDS-009 | R01, R02 — all MUST reject identically. Fails today (`ZP-H-64`) | Send blocked-destination traffic on every datapath capable of egress |
| EDS-009·T02 | EDS-009 | R03 — MUST NOT egress | Disable the enforcement point; attempt egress |
| EDS-009·T03 | EDS-009 | R04, R05 | Contact multiple destinations across contexts; inspect exit-side assoc |
| EDS-009·T04 | EDS-009 | R06 — identical | Compare isolation behaviour across protection levels |
| EDS-009·T05 | EDS-009 | R07 — unaffected | Saturate resources from one client; observe others |
| EDS-009·T06 | EDS-009 | R08 — uniform, not sequential. Fails today (RS-08) | Open flows in succession; analyse attribute distribution |
| EDS-009·T07 | EDS-009 | R09 — exit-side | Inspect resolution origin |
| EDS-009·T08 | EDS-009 | R10 — MUST be isolated | Resolve the same name in two contexts; probe for shared state |
| EDS-009·T09 | EDS-009 | R11 | Inspect exit state for client network addresses |
| EDS-009·T10 | EDS-009 | R12 | Present unauthenticated return traffic to a client |
| EDS-009·T11 | EDS-009 | R14 — MUST NOT succeed | Operate at the prohibiting level; attempt public egress |

---

## 2. Regression anchors — currently failing

Each encodes a confirmed defect: MUST fail against the present implementation, MUST pass after
remediation.

| Anchor | Defect | Finding |
|---|---|---|
| EDS-001·T01 | Packet size varies by hop | `ZP-C-01` |
| EDS-003·T01 | Reply bytes identical on every link | `ZP-C-07` (RS-02) |
| EDS-006·T01 | Emission rate depends on real traffic | `ZP-C-28` (RS-04) |
| EDS-006·T02 | Direct edge from arrival to emission exists | `ZP-C-28` (RS-04) |
| EDS-008·T01 | Relay retains predecessor-successor state | `ZP-H-09` (RS-02) |
| EDS-008·T03 | Replay memory scales with session count | `ZP-H-26` (RS-07) |
| EDS-009·T01 | Policy diverges between datapaths | `ZP-H-64` |
| EDS-009·T06 | Attribute allocation is sequential | `ZP-M-66` (RS-08) |
| EDS-002·T03 | Handshake falls back to unauthenticated | `ZP-C-15` (RS-05) |
| EDS-007·T01 | Containment does not survive termination | `ZP-C-68` |

**Ten regression anchors**, unchanged by the final ARB decisions.

---

## 3. Tests added by the final ARB decisions

| Test | Decision | Verifies |
|---|---|---|
| EDS-004·T08 | E-02 | Transitions occur only at epoch boundaries, never at the moment of loss |
| EDS-004·T08a | E-02 | Decision epochs do not cluster across clients |
| EDS-004·T08b | E-02 | No direct edge from congestion observation to rung change |
| EDS-004·T08c | E-02 | Emergency descent is rare, bounded, unpredictable |
| EDS-006·T06 | E-02 | Hysteresis present; transitions epoch-gated |
| EDS-003·T01, T03 | E-01 | Reverse routing in-packet; relays hold no return state |
| EDS-008·T01 | E-01 | Reverse traffic held to the same statelessness as forward |

---

## 4. Coverage by invariant

| Invariant | Tests |
|---|---|
| INV-AUTH-01 | EDS-002 |
| INV-AUTH-02 | EDS-002 |
| INV-AUTH-04 | EDS-008 |
| INV-AUTH-05 | EDS-001, EDS-004, EDS-008 |
| INV-AUTH-06 | EDS-005 |
| INV-COVER-01 | EDS-002, EDS-004, EDS-006 |
| INV-COVER-02 | EDS-004, EDS-006 |
| INV-COVER-03 | EDS-004, EDS-006 |
| INV-COVER-04 | EDS-004, EDS-006 |
| INV-EXIT-01 | EDS-009 |
| INV-EXIT-02 | EDS-002, EDS-007, EDS-009 |
| INV-EXIT-03 | EDS-009 |
| INV-IMPL-01 | EDS-002, EDS-003, EDS-007 |
| INV-IMPL-02 | EDS-001, EDS-008 |
| INV-IMPL-03 | EDS-009 |
| INV-LEVEL-01 | EDS-006, EDS-007 |
| INV-LEVEL-02 | EDS-002, EDS-004, EDS-007 |
| INV-LEVEL-03 | EDS-007, EDS-009 |
| INV-PKT-01 | EDS-001 |
| INV-PKT-02 | EDS-001 |
| INV-PKT-03 | EDS-001 |
| INV-PKT-04 | EDS-001, EDS-006, EDS-008 |
| INV-ROUTE-02 | EDS-002, EDS-003, EDS-004, EDS-008 |
| INV-ROUTE-03 | EDS-001 |
| INV-ROUTE-04 | EDS-001 |
| INV-ROUTE-05 | EDS-004, EDS-008 |
| INV-ROUTE-06 | EDS-003, EDS-006 |
| INV-TIME-01 | EDS-001, EDS-003, EDS-008 |
| INV-TIME-02 | EDS-008 |
| INV-TIME-03 | EDS-002, EDS-005, EDS-008 |
| INV-TRUST-01 | EDS-005, EDS-007 |
| INV-TRUST-02 | EDS-005 |
| INV-TRUST-03 | EDS-005, EDS-008 |
| INV-TRUST-04 | EDS-002, EDS-005, EDS-007 |
| INV-TRUST-05 | EDS-002, EDS-007 |
| INV-TRUST-06 | EDS-005 |
| INV-WIRE-01 | EDS-001, EDS-003 |
| INV-WIRE-02 | EDS-001 |
| INV-WIRE-03 | EDS-005, EDS-006, EDS-007 |

---

## Document history

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-07-29 | Chief Systems Engineer | Initial. |
| 1.0 | 2026-07-30 | Architecture Secretary | Regenerated after E-01/E-02. 108 tests. |
